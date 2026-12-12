"""Bounded system-manager readiness shared by nested boot fixtures."""
import threading
import time


def wait_systemd(probe, check_alive, timeout=90, *, booted=None):
    _wait_state(probe, check_alive, timeout, 'running', 1, ('initializing', 'starting'), booted)


def wait_systemd_unit(probe, timeout=90):
    _wait_state(probe, None, timeout, 'active', 3, ('activating',))


def _wait_state(probe, check_alive, timeout, ready, pending_code, pending, booted=None):
    deadline = time.monotonic() + timeout

    def remaining():
        left = deadline - time.monotonic()
        stage = 'systemd runtime directory' if booted is not None else 'system bus'
        assert left > 0, f'Nested {stage} did not become ready'
        return left

    while True:
        if booted is not None:
            if booted(remaining()):
                # Never return to the prerequisite after the first observation.
                booted = None
                continue
        else:
            result = probe(remaining())
            state = result.stdout.strip()
            if result.returncode == 0:
                assert state == ready, result.stdout
                return
            # Only a missing response can be a transient bus connection error.
            starting = result.returncode == pending_code and state in pending
            connecting = not state and 'Failed to connect' in result.stderr and any(
                text in result.stderr for text in ('No such file or directory', 'Connection refused',
                                                   'Resource temporarily unavailable'))
            assert starting or connecting, result
        if check_alive is not None:
            check_alive(remaining())
        # EVENT_WAIT: bounded bus/state reconciliation, never evidence of readiness.
        threading.Event().wait(min(0.1, max(0, deadline - time.monotonic())))
