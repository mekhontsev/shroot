"""Direct native fixtures under the caller's identity, with private child custody."""
import codecs
import hashlib
import os
from pathlib import Path
import selectors
import shlex
import shutil
import signal
import subprocess
import tempfile
import threading
import time

from fixture_executor import deadline_seconds


def open_pidfd(pid):
    if hasattr(os, 'pidfd_open'):
        return os.pidfd_open(pid)
    # Termux Python may omit this binding even when the kernel supports it.
    import ctypes
    libc = ctypes.CDLL(None, use_errno=True)
    fd = libc.pidfd_open(pid, 0) if hasattr(libc, 'pidfd_open') else libc.syscall(434, pid, 0)
    if fd < 0:
        error = ctypes.get_errno()
        raise OSError(error, os.strerror(error))
    return fd


def host_identity():
    status = Path('/proc/self/status').read_text().splitlines()
    fields = dict(line.split(':', 1) for line in status if ':' in line)
    try:
        selinux = Path('/proc/self/attr/current').read_text().strip().rstrip('\0')
    except OSError:
        selinux = None
    return dict(uid=os.getuid(), gid=os.getgid(), groups=os.getgroups(),
                kernel=os.uname().release, architecture=os.uname().machine,
                pageSize=os.sysconf('SC_PAGE_SIZE'), selinux=selinux,
                capabilities=fields.get('CapEff', '').strip(),
                seccomp=fields.get('Seccomp', '').strip())


def remove_fixture_tree(root):
    # Permission tests deliberately leave mode-zero directories. Restore only
    # owned directories after all fixture tasks have exited, never link targets.
    if not Path(root).exists():
        return
    os.chmod(root, 0o700, follow_symlinks=False)
    for directory, children, _ in os.walk(root, followlinks=False):
        for name in children:
            path = Path(directory) / name
            if not path.is_symlink():
                os.chmod(path, 0o700, follow_symlinks=False)
    shutil.rmtree(root)


class LocalExecutor:
    mode = 'local'
    console = None

    def __init__(self, output, prefix='fixture'):
        self.output = Path(output).resolve()
        self.output.mkdir(parents=True, exist_ok=True)
        self.shell = shutil.which('sh')
        if self.shell is None:
            raise RuntimeError('Native fixtures require a POSIX shell in PATH')
        self.identity = host_identity()
        self.uid, self.selinux = self.identity['uid'], self.identity['selinux']
        self.state = dict(host=self.identity)
        self.root = tempfile.mkdtemp(prefix='shroot-' + prefix + '-')
        self.directory = self.root
        self.closed = False
        self.keep = False
        self.active = set()
        self.lock = threading.Condition()

    @property
    def evidence(self):
        return dict(mode=self.mode, **self.identity, closed=self.closed, retained=self.keep)

    def fork(self, prefix='server'):
        return LocalExecutor(self.output, prefix)

    def execute(self, command, timeout=120, *, capture=False, on_line=None):
        return self.run([self.shell, '-c', command], timeout, on_line=on_line)

    def run(self, argv, timeout=120, *, on_line=None):
        deadline = None if timeout is None else time.monotonic() + deadline_seconds(timeout)
        with self.lock:
            if self.closed:
                raise RuntimeError('Fixture executor is closed')
            process = subprocess.Popen(argv, cwd=self.directory,
                env=dict(os.environ, TMPDIR=self.root), stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE, stderr=subprocess.STDOUT, start_new_session=True)
            self.active.add(process)
        output, pending = [], []
        decoder = codecs.getincrementaldecoder('utf-8')(errors='replace')

        def accept(text, final=False):
            output.append(text)
            if on_line is not None:
                lines = text.split('\n')
                if len(lines) > 1:
                    lines[0] = ''.join(pending) + lines[0]
                    pending.clear()
                    for line in lines[:-1]:
                        on_line(line + '\n')
                if lines[-1]:
                    pending.append(lines[-1])
                if final and pending:
                    on_line(''.join(pending))

        # A command may close stdout early or leave a descendant holding it.
        # Do not reap the leader until we have finished signalling its group.
        completed = -1
        exited = False
        try:
            completed = open_pidfd(process.pid)
            with selectors.DefaultSelector() as selector:
                selector.register(process.stdout, selectors.EVENT_READ)
                selector.register(completed, selectors.EVENT_READ)
                while selector.get_map():
                    remaining = None if deadline is None else deadline - time.monotonic()
                    if remaining is not None and remaining <= 0:
                        raise TimeoutError('Fixture command timed out: ' + shlex.join(argv)
                                           + '\n' + ''.join(output)[-8192:])
                    # EVENT_WAIT: observe both child exit and output EOF, or cancel at the deadline.
                    for key, _ in selector.select(remaining):
                        if key.fd == completed:
                            selector.unregister(completed)
                            self._signal(process, signal.SIGKILL)
                            exited = True
                        else:
                            chunk = os.read(process.stdout.fileno(), 65536)
                            accept(decoder.decode(chunk, final=not chunk), final=not chunk)
                            if not chunk:
                                selector.unregister(process.stdout)
        finally:
            with self.lock:
                if not exited:
                    self._signal(process, signal.SIGKILL)
                status = process.wait()
                if completed >= 0:
                    os.close(completed)
                process.stdout.close()
                self.active.discard(process)
                self.lock.notify_all()
        # Match the shell/app receipt contract, including native SIGSYS probes.
        return dict(exitCode=status if status >= 0 else 128 - status, output=''.join(output))

    @staticmethod
    def _signal(process, number):
        try:
            os.killpg(process.pid, number)
        except ProcessLookupError:
            pass

    def cancel(self):
        with self.lock:
            for process in self.active:
                self._signal(process, signal.SIGKILL)

    def close(self):
        with self.lock:
            if self.closed:
                return
            self.closed = True
            active = tuple(self.active)
            for process in active:
                self._signal(process, signal.SIGKILL)
            # EVENT_WAIT: command owners reap their children and release their pipes.
            if not self.lock.wait_for(lambda: not self.active, timeout=30):
                raise TimeoutError('Local fixture commands did not release their processes')
        if not self.keep:
            remove_fixture_tree(self.root)

    def upload(self, source, target, **options):
        source, target = Path(source), Path(target)
        shutil.copyfile(source, target)
        with target.open('rb') as stream:
            digest = hashlib.file_digest(stream, 'sha256').hexdigest()
        return dict(path=str(target), sha256=digest)

    def download(self, source, target, **options):
        return self.upload(source, target, **options)

    def chmod(self, mode, *targets):
        return self.execute(shlex.join(['chmod', mode, *map(str, targets)]))

    def native_path(self, target):
        return str(target)

    def host_tool(self, name):
        path = shutil.which(name)
        if path is None:
            # Termux can expose only its own prefix in PATH. Resolve the
            # requested utility without changing lookup for child processes.
            platform_root = os.environ.get('ANDROID_ROOT')
            if platform_root and os.path.isabs(platform_root):
                path = shutil.which(name, path=os.path.join(platform_root, 'bin'))
        if path is None:
            raise RuntimeError('Native fixture requires host utility: ' + name)
        return path
