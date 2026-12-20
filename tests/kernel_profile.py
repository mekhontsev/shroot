"""Host-kernel capability profiles shared by native and distribution runners."""
import json
import os
import shlex


class KernelProfile:
    default_comparison = ('native', 'linux-5.15')
    choices = (*default_comparison, 'linux-5.10', 'linux-5.4')
    variable = 'SHROOT_TEST_KERNEL_PROFILE'
    marker = 'SHROOT_KERNEL_PROFILE '

    def __init__(self, name=None, *, standalone=False):
        self.name = name if name is not None else os.environ.get(self.variable, 'native')
        if self.name not in self.choices:
            raise ValueError('Unknown kernel profile: ' + self.name)
        # A standalone --host exec inherits the BPF ceiling, not the
        # supervisor's typed restriction on the pointed-to ADDFD payload.
        self.addfd_mask = 2 if self.name == 'linux-5.10' and not standalone else 0
        self.options = [] if self.name == 'native' else ['--env', self.variable + '=' + self.name]
        # Android APK paths contain '='. env would consume the executable as
        # another assignment; pass it as a positional shell argument instead.
        self.environment = [] if self.name == 'native' else [
            'sh', '-c', shlex.join(['export', self.variable + '=' + self.name]) + '\nexec "$@"', 'kernel-profile']
        self.evidence = {'profile': self.name, 'scope': 'host', 'launches': []}

    @classmethod
    def add_argument(cls, parser):
        parser.add_argument('--kernel-profile', choices=cls.choices,
                            default=os.environ.get(cls.variable, 'native'),
                            help='Restrict native Shroot owners, not the emulated guest ABI; requires fixture helpers')

    def comparison(self):
        return ('native', self.name) if self.options else self.default_comparison

    def _records(self, output, required):
        records = []
        for line in output.splitlines():
            if line.startswith(self.marker):
                record = json.loads(line[len(self.marker):])
                if record.get('profile') != self.name or record.get('scope') != 'host' or record.get('verified') is not True:
                    raise AssertionError('Invalid kernel profile evidence: ' + repr(record))
                mask = record.get('addfdFlagMask')
                if type(mask) is not int or mask != self.addfd_mask:
                    raise AssertionError(f'{self.name}: expected ADDFD mask {self.addfd_mask}, got {mask!r}')
                records.append(record)
        if required and self.options and not records:
            raise AssertionError('No verified host kernel profile; a production or unprofiled helper was launched')
        return records

    def observe(self, output, required=False):
        records = self._records(output, required)
        self.evidence['launches'].extend(records)
        return records

    def observe_delivery(self, output, mode):
        prefix = 'SHROOT_FD_DELIVERY '
        routes = [line[len(prefix):] for line in output.splitlines() if line.startswith(prefix)]
        if len(routes) != 1 or routes[0] not in ('atomic', 'split', 'inbox'):
            raise AssertionError(f'Expected one FD delivery receipt for {mode}: {routes}')
        route = routes[0]
        required = {'linux-5.4': 'inbox', 'linux-5.10': 'split'}.get(self.name)
        if required and route != required:
            raise AssertionError(f'{self.name} {mode} did not exercise {required}: got {route}')
        self.evidence.setdefault('fdDelivery', {})[mode] = route
        return route

    def prepare(self, command, supervisor):
        if self.options:
            output = command([*self.environment, supervisor, '--test-kernel-profile'])
            records = self._records(output, required=True)
            if len(records) != 1:
                raise AssertionError('Expected one host kernel profile probe')
            self.evidence['probe'] = records[0]

    def bind_session(self, command, state):
        assert not state.get('closed') and state.get('ready'), 'Retained session is not ready'
        actual = state.get('kernelProfile', {}).get('profile', 'native')
        assert actual == self.name, (self.name, actual)
        if not self.options:
            return
        assert state.get('nativeBuild'), 'Profiled session requires fixture helpers'
        image = state['directory'] + '/libshroot_guest_image.so'
        launches = [json.loads(line) for line in command(
            [image, 'launches', state['environment']['store']]).splitlines() if line]
        owned = [item for item in launches if item.get('label') == state['id']]
        assert len(owned) == 1, 'Retained session must have one live owning launch'
        output = command(['head', '-c', '65536', state['directory'] + '/boot.log'])
        self.observe(output, required=True)
        self.evidence['owner'] = {'session': state['id'], 'launch': owned[0]}

    def shell(self, command):
        # Fixture runners retain this host-only selector for their supervisor,
        # which consumes it before guest entry. No executable data-file wrapper.
        prefix = (shlex.join(['export', self.variable + '=' + self.name]) if self.options
                  else 'unset ' + self.variable)
        return prefix + '\n' + command

    @classmethod
    def output(cls, output):
        # Keep diagnostics in the run artifact, not in a guest's JSON/text result.
        return ''.join(line for line in output.splitlines(keepends=True) if not line.startswith(cls.marker))
