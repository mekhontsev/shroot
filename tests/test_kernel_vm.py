#!/usr/bin/env python3
"""Run a kernel oracle, startup probe or Shroot guest as UID 1000 in offline QEMU."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import uuid
from image_fixture_io import copy_hashed, file_sha256 as sha256
from vm_ctest import run_suite, run_vm_case_watchdog


def contract_archive(work, init, fixture, argv=None):
    return fixture_archive(work, init, {'contract': fixture}, argv if argv is not None else ['/contract', '/work'])


def fixture_archive(work, init, binaries, argv=None, host_initramfs=(), report=None):
    with tempfile.TemporaryDirectory(dir=work, prefix='initramfs-') as staging:
        return write_archive(Path(staging), work / 'initramfs.cpio', init, binaries, argv, host_initramfs, report)


def append_host_layers(output, layers, report):
    # Hash the bytes staged for this boot, excluding final padding and the
    # kernel-specific archive. A single layer retains its original file hash.
    combined = hashlib.sha256()
    records = []
    for path in layers:
        padding = bytes(-output.tell() % 4)
        output.write(padding)
        combined.update(padding)
        digest = hashlib.sha256() if len(layers) > 1 else combined
        with path.open('rb') as source:
            while chunk := source.read(1024 * 1024):
                output.write(chunk)
                digest.update(chunk)
                if digest is not combined:
                    combined.update(chunk)
        records.append(dict(name=path.name, sha256=digest.hexdigest()))
    if report is not None:
        report.update(hostInitramfsSha256=combined.hexdigest(), hostLayers=records)
    output.write(bytes(-output.tell() % 4))


def write_archive(root, archive, init, binaries, argv, host_initramfs=(), report=None):
    directories = ('proc', 'sys', 'work', 'dev', 'tmp')
    if any(name.startswith('runtime/') for name in binaries):
        directories += ('runtime',)
    if 'work/contract' in binaries or 'rootfs.tar' in binaries:
        directories += ('work/tmp', 'work/proc', 'work/attached')
    if any(name.startswith('modules/') for name in binaries):
        directories += ('modules',)
    for name in directories:
        (root / name).mkdir()
        (root / name).chmod(0o755)
    staged = {}
    for name, source in {'init': init, **binaries}.items():
        with source.open('rb') as input_file, (root / name).open('wb') as output_file:
            staged[name], _ = copy_hashed(input_file, output_file)
        (root / name).chmod(0o644 if name == 'rootfs.tar' else 0o755)
    if report is not None:
        report['stagedSha256'] = staged
    entries = [*directories, 'init', *binaries]
    if argv is not None:
        (root / 'runtime.argv').write_bytes(b''.join(os.fsencode(word) + b'\0' for word in argv))
        (root / 'runtime.argv').chmod(0o644)
        entries.append('runtime.argv')
    (root / 'tmp').chmod(0o1777)
    if (root / 'work/tmp').is_dir():
        (root / 'work/tmp').chmod(0o1777)
    with archive.open('wb') as output:
        if host_initramfs:
            append_host_layers(output, host_initramfs, report)
            output.flush()
        subprocess.run(['cpio', '-o', '--format=newc', '--null', '--owner=0:0'],
                       cwd=root, input=b''.join(name.encode() + b'\0' for name in entries), stdout=output, check=True)
    return archive


def run_vm(command, serial, timeout, report, store, case_timeout=None):
    marker = 'SHROOT_ENTRY_ADMISSION '
    expired = None
    if case_timeout is not None:
        try:
            status = run_vm_case_watchdog(command, serial, timeout, case_timeout, report)
        except subprocess.TimeoutExpired as error:
            expired = error
    else:
        with serial.open('wb') as log:
            try:
                # EVENT_WAIT: wait for this VM to power off; run kills and reaps it on timeout.
                result = subprocess.run(command, stdin=subprocess.DEVNULL, stdout=log,
                                        stderr=subprocess.STDOUT, timeout=timeout)
                status = result.returncode
            except subprocess.TimeoutExpired as error:
                expired = error
                report['watchdogSeconds'] = timeout
    output = serial.read_text(errors='replace')
    print(output, end='', flush=True)
    if store:
        admissions = report['admissions'] = []
        for line in output.splitlines(keepends=True):
            if not line.startswith(marker):
                continue
            try:
                value = json.loads(line[len(marker):])
            except json.JSONDecodeError:
                value = None
            if line.endswith('\n') and isinstance(value, dict) and 'admittedMode' in value:
                admissions.append(value)
            else:
                report['invalidAdmissionRecords'] = report.get('invalidAdmissionRecords', 0) + 1
    if expired is not None:
        raise expired
    if report.get('invalidAdmissionRecords'):
        raise RuntimeError(f'Incomplete or malformed VM admission record; see {serial}')
    return status, output


ACCELERATORS = {
    'tcg': ('virt', 'max', 'tcg,thread=multi'),
    'kvm': ('virt,gic-version=host', 'host', 'kvm'),
    'hvf': ('virt,gic-version=3', 'host', 'hvf'),
}


def parse_options(argv):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('build', type=Path)
    parser.add_argument('--qemu', default='qemu-system-aarch64')
    parser.add_argument('--accel', choices=ACCELERATORS, default='tcg',
                        help='Use kvm on ARM64 Linux or hvf on Apple silicon; no fallback')
    parser.add_argument('--cpu', help='QEMU CPU model for TCG (default: max); KVM/HVF use the host CPU')
    parser.add_argument('--kernel', type=Path, required=True)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument('--fixture', type=Path)
    mode.add_argument('--runtime-probe', action='store_true',
                      help='Boot the static supervisor and bootstrap from BUILD and run --probe')
    mode.add_argument('--runtime-guest', type=Path,
                      help='Import this static ELF into a disposable Shroot store and execute it')
    mode.add_argument('--runtime-rootfs', type=Path,
                      help='Import a distribution archive and execute the command supplied in --guest-args')
    parser.add_argument('--host-initramfs', type=Path, action='append', default=[],
                        help='Trusted uncompressed newc host archive; repeat in extraction order')
    parser.add_argument('--timeout', type=int, default=180, help='External VM watchdog in seconds')
    parser.add_argument('--idle-timeout', type=int,
                        help='Fail the isolated VM after a sample interval without process-tree activity')
    parser.add_argument('--ctest', metavar='REGEX',
                        help='Run matching non-benchmark tests serially; continue after a stalled VM')
    parser.add_argument('--case-timeout', type=int, default=600,
                        help='Host watchdog per CTest case or verbose RUN/PASS progress (default: 600 s)')
    parser.add_argument('--memory-mib', type=int, help='VM RAM: default 1024 MiB for rootfs import, 512 otherwise')
    parser.add_argument('--nofile', type=int, help='Set the test user soft and hard FD limits before dropping privileges')
    parser.add_argument('--local-peer', action='store_true',
                        help='Add 192.0.2.2/24 and fd42::2/64 to VM loopback for offline native peers')
    disk = parser.add_mutually_exclusive_group()
    disk.add_argument('--store-disk-mib', type=int, help='Create a fresh ext4 disk instead of using the initramfs')
    disk.add_argument('--store-snapshot', type=Path,
                      help='Use a temporary QEMU snapshot of a prepared raw ext4 store disk')
    parser.add_argument('--store-module', action='append', type=Path, default=[],
                        help='Uncompressed kernel module needed for the disk; repeat in dependency order')
    parser.add_argument('--direct', action='store_true',
                        help='Use a direct directory instead of the inode store for --runtime-guest')
    parser.add_argument('--base', action='store_true',
                        help='Select Base entry for the store-backed runtime guest')
    parser.add_argument('--outer', choices=('base', 'lazy'),
                        help='Run the store-backed command inside a second independent Shroot of this mode')
    observation = parser.add_mutually_exclusive_group()
    observation.add_argument('--trace', action='store_true',
                             help='Log individual runtime events to the emulated serial port instead of summary statistics')
    observation.add_argument('--admission-only', action='store_true',
                             help='Verify entry selection without collecting per-operation statistics (test build)')
    parser.add_argument('--keep-initramfs', action='store_true',
                        help='Keep the boot archive for manual replay; logs, hashes and reports are always retained')
    parser.add_argument('--run-arg', action='append', default=[],
                        help='Additional argument to the store-backed launcher; repeat for options and operands')
    parser.add_argument('--guest-args', nargs=argparse.REMAINDER,
                        help='Pass every remaining argument verbatim to the guest or native fixture')
    if '--guest-args' in argv:
        # A guest's own "--" must not end option parsing in the VM driver.
        end = argv.index('--guest-args')
        args = parser.parse_args(argv[:end])
        args.guest_args = argv[end + 1:]
    else:
        args = parser.parse_args(argv)
    if args.cpu is not None and (not args.cpu or args.accel != 'tcg'):
        parser.error('--cpu requires a nonempty TCG CPU model')
    if args.idle_timeout is not None and not 0 < args.idle_timeout < args.timeout:
        parser.error('--idle-timeout must be positive and shorter than --timeout')
    if args.ctest is not None and (not args.runtime_rootfs or not args.idle_timeout or args.guest_args is not None):
        parser.error('--ctest requires --runtime-rootfs and --idle-timeout, without --guest-args')
    if args.case_timeout <= 0:
        parser.error('--case-timeout must be positive')
    return parser, args


def main():
    parser, args = parse_options(sys.argv[1:])
    runtime = args.runtime_guest or args.runtime_rootfs
    store = runtime and not args.direct
    if args.memory_mib is None:
        args.memory_mib = 1024 if args.runtime_rootfs else 512
    if args.runtime_rootfs and args.ctest is None and not (args.guest_args and args.guest_args[0].startswith('/')):
        parser.error('--runtime-rootfs requires an absolute guest command in --guest-args')
    if args.host_initramfs and not (args.runtime_rootfs or args.fixture):
        parser.error('--host-initramfs requires --runtime-rootfs or --fixture')
    if args.timeout <= 0 or args.memory_mib <= 0:
        parser.error('VM memory and watchdog must be positive')
    if args.nofile is not None and args.nofile <= 0:
        parser.error('--nofile must be positive')
    disk_requested = args.store_disk_mib is not None or args.store_snapshot is not None
    if disk_requested and not (store or args.fixture):
        parser.error('a store disk requires a store-backed guest or native fixture')
    if args.store_disk_mib is not None and args.store_disk_mib <= 0:
        parser.error('--store-disk-mib requires a positive size')
    if args.store_snapshot and not args.store_snapshot.is_file():
        parser.error('--store-snapshot requires a raw ext4 image file')
    if args.store_module and not disk_requested:
        parser.error('--store-module requires --store-disk-mib or --store-snapshot')
    if args.guest_args is not None and args.runtime_probe:
        parser.error('--guest-args requires --runtime-guest or --fixture')
    if args.direct and not args.runtime_guest:
        parser.error('--direct requires --runtime-guest')
    if args.trace and not runtime:
        parser.error('--trace requires a runtime guest')
    if args.admission_only and not store:
        parser.error('--admission-only requires a store-backed runtime guest')
    if (args.base or args.outer or args.run_arg) and not store:
        parser.error('--base, --outer and --run-arg require a store-backed guest')
    if '--' in args.run_arg:
        parser.error('the launcher command boundary is supplied by the runner')
    work = (args.build / ('kernel-vm-' + uuid.uuid4().hex)).resolve()
    work.mkdir(parents=True)
    if args.ctest is not None:
        run_suite(args.build.resolve(), args.ctest, work,
                  lambda path, command: boot_vm(args, path, command))
    else:
        boot_vm(args, work, args.guest_args)


def boot_vm(args, work, guest_args):
    runtime = args.runtime_guest or args.runtime_rootfs
    store = runtime and not args.direct
    report = {'passed': False, 'kernelOracleOnly': args.fixture is not None}
    try:
        init = args.build / 'libshroot_guest_vm_init.so'
        if not args.fixture:
            names = ['supervisor', 'bootstrap']
            if store:
                names.extend(('run', 'service'))
            if args.runtime_rootfs:
                names.append('image')
            paths = [args.build / f'libshroot_guest_{name}.so' for name in names]
            binaries = {'runtime/' + path.name: path for path in paths}
            if runtime:
                binaries['rootfs.tar' if args.runtime_rootfs else 'work/contract'] = runtime
                observe = (['--env', 'SHROOT_TEST_REPORT_ENTRY=1'] if args.admission_only else
                           ['--diagnostics' if args.trace else '--statistics'])
                report['observation'] = 'admission-only' if args.admission_only else observe[0][2:]
                if args.direct:
                    argv = ['/runtime/libshroot_guest_supervisor.so', *observe, '/runtime/libshroot_guest_bootstrap.so', '/work']
                else:
                    run = '/runtime/libshroot_guest_run.so'
                    if args.runtime_rootfs:
                        # The instance can refer to its sibling image using the host library path.
                        source = target = '/tmp/library'
                        inner_store = source + '/store'
                    else:
                        source, target = '/tmp/store', '/inner-store'
                        inner_store = target if args.outer else source
                    argv = [run, *observe, '--env', f'SHROOT_MACHINE_ENTRY={int(not args.base)}',
                            '--store', inner_store, *args.run_arg, '--']
                    if args.outer:
                        argv = [run, *observe, '--store', '/tmp/outer', '--user', '1000:1000',
                                '--env', f'SHROOT_MACHINE_ENTRY={int(args.outer == "lazy")}',
                                '--bind-create', '/runtime', '/runtime', '--bind-create', source, target,
                                '--', *argv]
                command = guest_args if args.runtime_rootfs else ['/contract', *(guest_args or [])]
                report['runtimeArgv'] = [*argv, *command]
        else:
            report['fixtureArgv'] = ['/contract', *(guest_args if guest_args is not None else ['/work'])]
            binaries = {'contract': args.fixture}
        if args.store_module:
            report['storeModules'] = []
            for i, module in enumerate(args.store_module):
                binaries[f'modules/{i}.ko'] = module
                report['storeModules'].append({'name': module.name})
        archive = fixture_archive(work, init, binaries, report.get('runtimeArgv', report.get('fixtureArgv')),
                                  args.host_initramfs, report)
        staged = report['stagedSha256']
        if not args.fixture:
            report['runtimeSha256'] = {name: digest for name, digest in staged.items() if name.startswith('runtime/')}
        if args.fixture or runtime:
            fixture_name = 'contract' if args.fixture else 'rootfs.tar' if args.runtime_rootfs else 'work/contract'
            report['fixtureSha256'] = staged[fixture_name]
        for i, module in enumerate(report.get('storeModules', [])):
            module['sha256'] = staged[f'modules/{i}.ko']
        report.update({'kernelSha256': sha256(args.kernel), 'initSha256': staged['init']})
        boot = ('console=ttyAMA0 rdinit=/init panic=-1 shroot.kernel_fixture=1 random.trust_cpu=on'
                f' shroot.epoch={int(time.time())}')
        if args.idle_timeout is not None:
            boot += f' shroot.idle_timeout={args.idle_timeout}'
            report['idleTimeoutSeconds'] = args.idle_timeout
        if args.nofile is not None:
            boot += f' shroot.nofile={args.nofile}'
        if args.local_peer:
            boot += ' shroot.local_peer=1'
        if args.runtime_probe:
            boot += ' shroot.runtime_probe=1'
        elif runtime:
            boot += ' shroot.runtime_guest=' + ('rootfs' if args.runtime_rootfs else 'direct' if args.direct else 'store')
            if args.outer:
                boot += ' shroot.nested=1'
        machine, cpu, accelerator = ACCELERATORS[args.accel]
        if args.cpu is not None:
            cpu = args.cpu
        disk_args = []
        if args.store_disk_mib is not None or args.store_snapshot is not None:
            if args.store_snapshot:
                disk = args.store_snapshot.resolve()
                report['scratchDisk'] = {'snapshotSha256': sha256(disk), 'sizeBytes': disk.stat().st_size}
            else:
                disk = work / 'store.ext4'
                with disk.open('wb') as f:
                    f.truncate(args.store_disk_mib * 1024 ** 2)
                mkfs = ['mke2fs', '-q', '-F', '-t', 'ext4', '-b', '4096',
                        '-O', 'none,has_journal,extent,filetype,ext_attr,dir_index,sparse_super', str(disk)]
                report['scratchDisk'] = {'sizeMiB': args.store_disk_mib, 'formatCommand': mkfs}
                subprocess.run(mkfs, check=True)
            drive = 'if=none,id=store,format=raw,file=' + str(disk).replace(',', ',,')
            if args.store_snapshot:
                drive += ',snapshot=on'
            disk_args = ['-drive', drive, '-device', 'virtio-blk-device,drive=store']
            boot += f' shroot.store_disk={len(args.store_module)}'
        command = [args.qemu, '-machine', machine, '-cpu', cpu, '-accel', accelerator,
                   '-smp', '2', '-m', str(args.memory_mib),
                   '-nographic', '-monitor', 'none', '-nic', 'none', '-no-reboot',
                   '-kernel', str(args.kernel.resolve()), '-initrd', str(archive),
                   *disk_args, '-append', boot]
        report['command'] = command
        status, output = run_vm(command, work / 'serial.log', args.timeout, report, store,
                                case_timeout=args.case_timeout if args.ctest is not None else None)
        results = [line for line in output.splitlines(keepends=True)
                   if line.startswith(('PASS kernel contract in VM ', 'FAIL kernel contract in VM '))]
        if status or results != ['PASS kernel contract in VM status=0\n']:
            raise RuntimeError(f'VM contract failed (QEMU exit {status}); see {work}/serial.log')
        if args.idle_timeout is not None:
            marker = f'VM process-tree watchdog: idle interval {args.idle_timeout} s'
            if marker not in output.splitlines():
                raise RuntimeError('VM init did not confirm the requested process-tree watchdog')
        if store:
            expected = ([args.outer] if args.outer else []) + ['base' if args.base else 'lazy']
            actual = [record['admittedMode'] for record in report['admissions']]
            if actual[:len(expected)] != expected:
                raise RuntimeError(f'Expected runtime admissions {expected}, observed {actual}')
        if args.runtime_probe and 'machine-entry=1\n' not in output.splitlines(keepends=True):
            raise RuntimeError('runtime exited without reporting machine entry')
        report['passed'] = True
    except Exception as error:
        report['failure'] = repr(error)
        raise
    finally:
        if not args.keep_initramfs:
            (work / 'initramfs.cpio').unlink(missing_ok=True)
        (work / 'store.ext4').unlink(missing_ok=True)
        (work / 'report.json').write_text(json.dumps(report, indent=2) + '\n')
        print('Report:', work / 'report.json', flush=True)


if __name__ == '__main__':
    main()
