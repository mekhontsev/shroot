#!/usr/bin/env python3
"""Compare native and Shroot resource ownership under the selected executor."""
import argparse
import importlib.util
import json
from pathlib import Path
import re
import shlex
import statistics
import tempfile
import uuid
from kernel_profile import KernelProfile
from fixture_executor import (FixtureExecutor, FixtureWatchdog, bounded_shell, check_installed_comparison, fixture_records,
                              guest_command, probe_native_capability)
from test_ipc_credentials_runtime import custody_cases


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("build", type=Path)
    parser.add_argument("--config", type=Path, default=Path.home() / ".codex/config.toml")
    parser.add_argument("--server")
    parser.add_argument("--keep", action="store_true")
    parser.add_argument("--diagnostics", action="store_true")
    parser.add_argument("--case", choices=("all", "process-resources", "roots", "cgroup", "cgroup-bpf", "namespaces", "pid-namespace", "device-binds", "proc-fifo-names", "descriptor-metadata", "devpts", "memfd-views", "mount-capacity", "mount-fdinfo", "tmpfs", "mqueue", "mount-flags", "supervisor-state", "robust-futex", "control-event", "wait-fast-paths", "launch-cancel", "event-fairness", "kernel-baseline", "kernel-smoke", "mapping-task", "private-memory", "pidfd-table", "fd-observation", "fd-range", "native-name-events", "directory-rights", "watch-registration", "proc-custody", "exec-custody", "open-job", "ofd-order", "fd-handoff", "fd-parcel", "fd-messages", "ipc-peer", "ipc-origins", "ipc-origin-guest", "ipc-paths", "ipc-ancillary", "ipc-custody", "mount-policy", "mount-graph", "mount-namespace", "inode-custody", "origin-transfer", "transient-store", "fd-custody", "fd-custody-dirfd", "fd-custody-nofollow", "fd-lifecycle", "restricted-descriptors", "fs-dispatch", "fs-buffer", "fs-signals", "fs-results", "fs-export", "fs-return", "fs-directory", "fs-capture", "fs-provider", "xattr", "input-session", "kmsg", "rpc", "stores", "durability"), default="all",
                        help="Run resource regressions, FD handoff/parcel, terminal RPC custody, native FD lifecycle, or worker transport")
    parser.add_argument("--range-group", choices=("table", "birth", "shared", "publication"),
                        help="Run one independent FD range group in both execution modes")
    parser.add_argument("--compare-installed", action="store_true",
                        help="Compare identical metadata/spawn fixtures with the installed runtime")
    KernelProfile.add_argument(parser)
    FixtureExecutor.add_argument(parser)
    args = FixtureWatchdog.parse(parser)
    if args.external_watchdog and args.executor != "local":
        parser.error("An external watchdog requires local custody of the process tree")
    if args.range_group and args.case != "fd-range":
        parser.error("--range-group requires --case fd-range")
    profile = KernelProfile(args.kernel_profile)
    if args.compare_installed:
        check_installed_comparison(parser, args.executor, profile)
        if args.case != "all":
            parser.error("--compare-installed requires the full resource suite")
    executor = FixtureExecutor.connect(args.build, args.executor, 'resources',
                                       config=args.config, server=args.server)
    executor.keep = args.keep
    root = executor.root
    def executable(name):
        directory = executor.libraries if args.executor == 'app' else root
        return directory + '/libshroot_guest_' + name + '.so'
    guest_run = executable("run")
    supervisor_run = shlex.join([*profile.environment, executable("supervisor")])
    result = {**executor.state, "root": root, "case": args.case, "checks": []}
    result['kernelProfile'] = profile.evidence

    def deadline(seconds):
        return "".join(" " + word for word in args.launch_deadline(seconds))

    def native_capability(name):
        def observe(argv, quiet, timeout):
            return executor.execute(shlex.join(argv), args.wall_timeout(timeout))
        return probe_native_capability(observe, result, executable("resource_guest"), name)

    def check(name, command, contains=None, patterns=(), exit_code=0, absent_patterns=(), kernel=None, profile_log=None,
              entry_mode=None, failures=None, watchdog=None):
        timeout = args.wall_timeout(120)
        if watchdog is not None:
            limit = args.wall_timeout(watchdog)
            command = bounded_shell(executor, command, limit, kill_after=5)
            if executor.mode == "local":
                timeout = limit
        command = (kernel or profile).shell(command)
        entry = {"name": name, "command": command, "passed": False}
        result["checks"].append(entry)
        try:
            value = executor.execute(command, timeout, capture='--diagnostics' in command)
        except Exception as error:
            entry["error"] = str(error)
            raise
        passed = value["exitCode"] == exit_code and (contains is None or contains in value["output"])
        passed = passed and all(re.search(pattern, value["output"]) for pattern in patterns)
        passed = passed and not any(re.search(pattern, value["output"]) for pattern in absent_patterns)
        if entry_mode is not None:
            admissions = fixture_records(value['output'], 'SHROOT_ENTRY_ADMISSION ')
            entry['admissions'] = admissions
            passed = passed and [(item.get('requestedMode'), item.get('admittedMode'))
                                 for item in admissions] == [(entry_mode, entry_mode)]
        entry.update(passed=passed, **value)
        active = kernel or profile
        if passed and '--test-kernel-profile' not in command and active.options:
            launching = (kernel is not None or guest_run in command and '--store ' in command
                         or supervisor_run + ' ' in command)
            try:
                output = value['output']
                if profile_log:
                    diagnostic = executor.execute(shlex.join(['head', '-c', '65536', profile_log]), args.wall_timeout(120))
                    assert diagnostic['exitCode'] == 0, 'Cannot read redirected profile admission'
                    output += '\n' + diagnostic['output']
                    entry['profileLog'] = profile_log
                active.observe(output, required=launching)
            except AssertionError as error:
                entry.update(passed=False, profileFailure=str(error))
                raise
        status = f"PASS {name}" if passed else f"FAIL {name}: exit={value['exitCode']} expected={exit_code}"
        print(status + "\n" + value["output"], flush=True)
        if not passed:
            if failures is None:
                raise RuntimeError(name)
            failures.append(name)
        return value

    def check_fd_ranges():
        # The full resource fixture already runs these three cases in-process.
        basic = (("range-slot", "PASS close_range single CLOEXEC:"),
                 ("range-detach", "PASS close_range UNSHARE:"),
                 ("range-sparse", "PASS close_range CLOEXEC:")) if args.case == "fd-range" else ()
        table = (("first-open-slot", "PASS first open:"), *basic, ("range-batch", "PASS private range:"),
                 ("range-capacity", "PASS shared empty range:"),
                 ("range-private-budget", "PASS private FD range:"),
                 ("range-origin", "PASS shared range: copied or retained namespace descriptor identity"),
                 ("range-origin-exec", "PASS CLOEXEC origin:"),
                 ("range-copy", "PASS shared range: reservation action 3"))
        birth = (("range-fork-native", "PASS fork with pending accept: native"),
                 ("range-fork-early", "PASS fork with pending accept: typed early"),
                 ("range-fork-late", "PASS fork with pending accept: typed late"),
                 ("range-fork-signal", "PASS typed fd in accept signal handler: restart=0"),
                 ("range-fork-restart", "PASS typed fd in accept signal handler: restart=1"),
                 ("range-fork-reuse-native", "PASS fork with pending accept: typed late"),
                 ("range-fork-reuse-typed", "PASS fork with pending accept: typed late"),
                 ("range-fork-sibling", "PASS fork with pending accept: typed early, separate-table sibling"),
                 ("range-fork-sibling-late", "PASS fork with pending accept: typed late, separate-table sibling"))
        shared = (("range-shared", "PASS shared range:"), ("range-shared-detach", "PASS shared range:"),
                 ("range-snapshot", "PASS shared range: fork sees one complete mark"),
                 ("range-reserved", "PASS shared range: reservation action 0"),
                 ("range-reserved-cancel", "PASS shared range: reservation action 1"),
                 ("range-reserved-split", "PASS shared range: reservation action 2"),
                 ("range-interleaved", "PASS shared range: one reservation cancelled"),
                 ("range-native-reuse", "PASS shared range: one reservation cancelled"),
                 ("range-terminal", "PASS shared range: dead allocator's slot reused"),
                 ("range-terminal-socket", "PASS shared range: dead allocator's slot reused"),
                 ("range-terminal-single", "PASS shared range: dead allocator's slot reused outside"),
                 ("range-restart", "PASS shared range: restarted accept"),
                 ("range-restart-pair", "PASS shared range: another marked attempt survives restart"))
        publication = (("range-live-receipt", "PASS shared range: flag visible at first live observation"),
                 ("range-racing-fork", "PASS shared range: fork races with marked publication"),
                 ("range-racing-unshare", "PASS shared range: unshare races with marked publication"),
                 ("range-copy-holes", "PASS shared range: copied holes reusable before both marked accepts return"),
                 ("range-copy-cancel", "PASS shared range: cancelling a later attempt preserves the earlier mark"),
                 ("range-copy-cancel-pair", "PASS shared range: cancellation preserves the other mark in the same batch"),
                 ("range-copy-terminal", "PASS shared range: allocator death preserves the other mark on copy"),
                 ("range-copy-terminal-open", "PASS shared range: open after allocator death preserves the other mark on copy"),
                 ("range-copy-terminal-event", "PASS shared range: native reuse after allocator death preserves the published mark on copy"),
                 ("range-published-death", "PASS shared range: a published mark survives allocator death but not close"),
                 ("range-writer-death", "PASS shared range: death after first visible mark preserves the complete word"),
                 ("range-racing-exec", "PASS shared range: exec excludes the pending or published marked socket"),
                 ("range-live-copy", "PASS shared range: first live flag retained by fork and unshare"))
        failures = []
        for enabled, mode in enumerate(('base', 'lazy')):
            runner = (guest_run + f" --env SHROOT_MACHINE_ENTRY={enabled} --env SHROOT_TEST_REPORT_ENTRY=1"
                      + " --store " + root + f"/store{deadline(60)} -- /bin/test --cases /tmp ")
            for name, cases in (("table", table), ("birth", birth), ("shared", shared), ("publication", publication)):
                if args.range_group and name != args.range_group:
                    continue
                check(f"guest range {name} {mode}", runner + shlex.join(case for case, _ in cases),
                      patterns=[re.escape(marker) for _, marker in cases], entry_mode=mode, failures=failures)
        if failures:
            raise RuntimeError('Failed FD range checks: ' + ', '.join(failures))

    diagnostics = " --diagnostics" if args.diagnostics else ""

    def prepare_resource_image(*, root_test=False, native=False, attached=False):
        source = root + "/source"
        directories = [source + "/tmp", source + "/bin"]
        if native:
            directories.append(root + "/native")
        if attached:
            directories.append(source + "/attached")
        check("fixture directories", shlex.join(["mkdir", "-p", *directories]))
        check("stage guest image", shlex.join(["cp", executable("resource_guest"), source + "/bin/test"]))
        if root_test:
            check("stage root fixture", shlex.join(["cp", executable("root_guest"), source + "/bin/root-test"]))
        check("import fixture", shlex.join([executable("service"), "--import", source, root + "/store"]))

    def check_store_case(case, message, mode=None, *, options=()):
        entry = ""
        if mode:
            entry = f" --env SHROOT_MACHINE_ENTRY={int(mode == 'lazy')} --env SHROOT_TEST_REPORT_ENTRY=1"
        check(f"guest {case} {mode or 'default'}", guest_run + " --user 0:0" + diagnostics + entry
              + " " + shlex.join(options)
              + " --store " + root + f"/store{deadline(90)} -- /bin/test " + case,
              message, entry_mode=mode)

    def check_guest_modes(*cases, options=()):
        for mode in ('base', 'lazy'):
            for case, message in cases:
                check_store_case(case, message, mode, options=options)

    def check_cgroups():
        check_guest_modes(("cgroup", "PASS guest cgroup:"),
                          ("cgroup-pid", "PASS guest cgroup: PID namespace"),
                          ("cgroup-namespace", "PASS guest cgroup namespace:"))
        check_cgroup_bpf()

    def check_cgroup_bpf():
        check_guest_modes(("cgroup-bpf", "PASS guest cgroup BPF:"))

    def check_devpts():
        check_guest_modes(("devpts", "PASS guest devpts:"),
                          ("devpts-pid", "PASS guest devpts: PID namespace"))

    def check_memfd_views():
        check_guest_modes(("memfd-views", "PASS live readonly memfd:"))

    def check_mount_capacity():
        check_guest_modes(("mount-capacity", "PASS guest mount capacity:"))

    def check_mount_fdinfo():
        check_guest_modes(("mount-fdinfo", "PASS mount table fdinfo"))

    def check_tmpfs():
        check_guest_modes(("tmpfs", "PASS guest tmpfs:"))

    def check_pid_namespace():
        check("PID namespace identity indexes", executable("test_pid_namespace"),
              "PASS PID reverse index:")
        check("native PID selectors", executable("resource_guest") + " pid-namespace selectors",
              "PASS PID selectors:", patterns=("PASS waitid selectors:",))
        check_guest_modes(("pid-namespace reaped-signal", "PASS debugger and recipient retain reaped SIGCHLD identity"),
                          ("pid-namespace", "PASS guest PID namespaces:"))

    def check_devices():
        check_guest_modes(("device-nodes", "PASS guest device nodes:"),
                          ("device-bind", "PASS guest device binds:"))

    def check_descriptor_metadata():
        check_guest_modes(("descriptor-metadata routed /tmp", "PASS descriptor metadata: routed"),
                          options=('--network', 'routed'))

    def check_proc_fifo_names():
        check_guest_modes(("proc-fifo-names", "PASS named FIFO proc descriptor links"))

    def check_namespaces():
        check_devices()
        check_guest_modes(("keyring", "PASS guest keyring absence:"))
        check("native memfd metadata", executable("resource_guest") + " native-metadata", "PASS native metadata:")
        check_guest_modes(("native-metadata", "PASS native metadata:"))
        check_cgroups()
        check_devpts()
        check_pid_namespace()
        check_guest_modes(("setns", "PASS guest setns:"))
        check_store_case("overlay", "PASS guest overlay:")
        check_guest_modes(("namespace-handles", "PASS guest namespace handles:"))
        check_store_case("namespace-mounts-pid", "PASS PID-scoped namespace mounts:")
        check_mount_flags()
        check_tmpfs()
        check_store_case("user-proc", "PASS guest user proc files:")
        check_store_case("user-namespace", "PASS guest user namespaces:")
        check_store_case("user-limits", "PASS guest user namespace limits:")
        check("direct guest UTS namespace lifecycle", supervisor_run + diagnostics + " --user 0:0 --hostname launch-name "
              + executable("bootstrap") + " " + root + "/source /bin/test uts-namespace", "PASS guest UTS namespaces:")
        runner = (guest_run + diagnostics + " --user 0:0 --hostname launch-name --statistics --store "
                  + root + f"/store{deadline(90)}")
        for kind in ("UTS", "IPC", "mount"):
            for mode in (('lazy',) if kind == 'mount' else ('base', 'lazy')):
                patterns = (r'MD_EXECUTION taskEntries=[1-9][0-9]*',) if mode == 'lazy' and kind == 'UTS' else ()
                check(f"guest {kind} namespace lifecycle {mode}",
                      runner + f" --env SHROOT_MACHINE_ENTRY={int(mode == 'lazy')} -- /bin/test " + kind.lower() + "-namespace",
                      "PASS guest " + kind + " namespaces:", patterns=patterns, entry_mode=mode)

    def check_mount_flags():
        marker = r"PASS mount rights: truncated=([01]),"
        native = check("native mount rights", executable("resource_guest") + " mount-flags native",
                       patterns=(marker,))
        truncated = re.search(marker, native['output']).group(1)
        for entry, mode in enumerate(('base', 'lazy')):
            check(f"guest mount flags {mode}", guest_run + diagnostics + " --user 0:0"
                  + f" --env SHROOT_MACHINE_ENTRY={entry} --env SHROOT_TEST_REPORT_ENTRY=1"
                  + " --admit-elf /bin/test --store "
                  + root + f"/store --bind /dev /attached{deadline(90)} -- /bin/test mount-flags " + truncated,
                  "PASS guest mount flags", entry_mode=mode)

    def check_kernel_workflows():
        smoke = args.case == "kernel-smoke"
        if not smoke:
            check("native read capture", executable("resource_guest") + " read-capture "
                  + root + "/native", "PASS read capture:")
        result['kernelComparison'] = []
        profiles = [profile] if smoke else [KernelProfile(name) for name in profile.comparison()]
        for selected in profiles:
            name = selected.name
            if 'probe' not in selected.evidence:
                selected.prepare(lambda argv: check('kernel admission ' + name, shlex.join(argv), kernel=selected)['output'],
                                 executable("supervisor"))
            result['kernelComparison'].append(selected.evidence)
            for entry, mode in enumerate(('base', 'lazy')):
                runner = shlex.join([executable("run"), *selected.options,
                                    '--statistics', '--env', f'SHROOT_MACHINE_ENTRY={entry}',
                                    '--user', '0:0', '--store', root + '/store', *args.launch_deadline(90),
                                    '--', '/bin/test']) + ' '
                value = check(f'guest kernel contract {name} entry={entry}', runner + 'kernel-profile',
                              'PASS kernel profile guest:', kernel=selected, entry_mode=mode)
                route = selected.observe_delivery(value['output'], mode)
                records = fixture_records(value['output'], 'SVC_RUNTIME_STATS ')
                completed = sum(record['completed'] for record in records)
                if (entry and not completed) or (not entry and completed):
                    raise AssertionError('Kernel profile changed the requested syscall entry mode')
                if smoke:
                    print(f'PASS kernel smoke: {name} {mode} delivery={route} lazyCalls={completed}', flush=True)
                    continue
                for case, message in (("read-capture", "PASS read capture:"),
                                      ("proc-thread-capture", "PASS proc task capture"),
                                      ("buffer-descriptors", "PASS buffered descriptors"),
                                      ("buffer-data", "PASS buffered data inputs"),
                                      ("buffer-import", "PASS buffered imported dirfd")):
                    check(f'guest {case} {name} entry={entry}', runner + case + ' /tmp', message, kernel=selected)

    def check_native_name_events():
        marker = "PASS native name operations:"
        failures = []
        check("native name events", executable("resource_guest") + " native-name-events " + root + "/native",
              marker, failures=failures)
        for enabled, mode in enumerate(('base', 'lazy')):
            runner = (guest_run + f" --env SHROOT_MACHINE_ENTRY={enabled} --env SHROOT_TEST_REPORT_ENTRY=1"
                      + " --store " + root + "/store --bind " + root + "/native /attached"
                      + f"{deadline(90)} -- /bin/test native-name-events ")
            for kind, path in (("store", "/tmp"), ("native attachment", "/attached")):
                check(f"{kind} name events {mode}", runner + path, marker, entry_mode=mode, failures=failures)
        if failures:
            raise RuntimeError('Failed name event checks: ' + ', '.join(failures))

    def check_directory_rights():
        for entry, mode in enumerate(('base', 'lazy')):
            runner = (guest_run + f" --env SHROOT_MACHINE_ENTRY={entry} --env SHROOT_TEST_REPORT_ENTRY=1"
                      + " --store " + root + "/store --bind " + root + "/native /attached"
                      + f"{deadline(90)} -- /bin/test directory-rights ")
            for kind, path in (("store", "/tmp"), ("native attachment", "/attached")):
                check(f"{kind} directory rights {mode}", runner + path,
                      "PASS directory SCM_RIGHTS transfer", entry_mode=mode)

    def check_xattrs():
        check("native xattr with full table", executable("resource_guest") + " xattr-slots-native "
              + root + "/native", "PASS xattr without private FDs")
        check("guest xattr with full table", guest_run + " --diagnostics --store " + root
              + f"/store{deadline(90)} -- /bin/test xattr-slots /tmp", "PASS xattr without private FDs")
        for entry in (0, 1):
            for case, location in (("xattr-at", "/tmp"), ("xattr-at-bind", "/attached")):
                check(f"guest xattr-at entry={entry} location={location}", guest_run
                      + f" --env SHROOT_MACHINE_ENTRY={entry} --store " + root
                      + "/store --bind " + root + "/native /attached"
                      + f"{deadline(90)} -- /bin/test {case} {location}",
                      "PASS xattr-at:")
        check("direct xattr-at", supervisor_run + " --user 0:0 "
              + executable("bootstrap") + " " + root + "/source /bin/test xattr-at /tmp",
              "PASS xattr-at:")

    def check_buffer_descriptors():
        check("native pair output", executable("resource_guest") + " pair-output", "PASS pair output:")
        for entry in (0, 1):
            for network in ("host", "none"):
                check(f"guest pair output entry={entry} network={network}", guest_run + " --user 0:0"
                      + f" --network {network} --env SHROOT_MACHINE_ENTRY={entry} --store "
                      + root + "/store -- /bin/test pair-output", "PASS pair output:")
        check("native parallel reads", executable("resource_guest") + " parallel-read "
              + root + "/native", "PASS parallel read: threads=32 completed=128000")
        for entry in (0, 1):
            check(f"guest parallel reads entry={entry}", guest_run
                  + f" --env SHROOT_MACHINE_ENTRY={entry} --store "
                  + root + f"/store{deadline(90)} -- /bin/test parallel-read /tmp",
                  "PASS parallel read: threads=32 completed=128000")
        for mode in range(4):
            check(f"native result custody mode={mode}", executable("resource_guest") + " result-custody "
                  + root + f"/native {mode}", "PASS cancellation stress:")
            for entry in (0, 1):
                # Prove both ownership paths explicitly: lazy discovery can
                # redirect the first open before a notification result exists.
                carrier = (r"MD_BROKER nativeOpen=[1-9]\d*" if entry and not mode
                           else r"MD_BROKER resultDeliveries=[1-9]\d*")
                check(f"guest result custody mode={mode} entry={entry}",
                      guest_run + " --statistics --env SHROOT_MACHINE_ENTRY="
                      + str(entry) + " --store " + root
                      + f"/store{deadline(90)} -- /bin/test result-custody /tmp {mode}",
                      "PASS cancellation stress:", patterns=(carrier,))
        check_xattrs()
        check_native_name_events()
        check("native watches with full table", executable("resource_guest") + " watch-slots "
              + root + "/native", "PASS watch paths without private FDs")
        check("guest watches with full table", guest_run + " --diagnostics --store " + root
              + f"/store{deadline(90)} -- /bin/test watch-slots /tmp", "PASS watch paths without private FDs")
        check("native imported dirfd", executable("resource_guest") + " buffer-import "
              + root + "/native", "PASS buffered imported dirfd")
        check("guest imported dirfd", guest_run + " --diagnostics --store " + root
              + f"/store{deadline(90)} -- /bin/test buffer-import /tmp", "PASS buffered imported dirfd")
        check("native data input control", executable("resource_guest") + " buffer-data "
              + root + "/native", "PASS buffered data inputs")
        check("guest buffered data input", guest_run + " --diagnostics --store " + root
              + f"/store{deadline(90)} -- /bin/test buffer-data /tmp", "PASS buffered data inputs")
        check("native buffered descriptors", executable("resource_guest") + " buffer-descriptors "
              + root + "/native", "PASS buffered descriptors")
        check("guest buffered descriptors", guest_run + " --diagnostics --store " + root
              + f"/store{deadline(90)} -- /bin/test buffer-descriptors /tmp", "PASS buffered descriptors")
        check("guest mapped FIFO", guest_run + " --diagnostics --store " + root
              + f"/store{deadline(90)} -- /bin/test buffer-fifo /tmp", "PASS mapped FIFO")

    def check_captures():
        check("native private-thread proc selection", executable("resource_guest") + " proc-thread-capture "
              + root + "/native", "PASS proc task capture")
        check("guest private-thread proc selection", guest_run + " --diagnostics --store " + root
              + f"/store{deadline(90)} -- /bin/test proc-thread-capture /tmp", "PASS proc task capture")
        check("native capture terminal control", executable("resource_guest") + " capture-terminal-native "
              + root + "/native", "PASS capture terminal ownership")
        check("guest capture terminal ownership", guest_run + " --diagnostics --store " + root
              + f"/store{deadline(90)} -- /bin/test capture-terminal /tmp", "PASS capture terminal ownership")
        # An inherited directory has no guest-open origin. Its capture may use
        # permitted native inspection; logical dumpability does not force the
        # helper path. Protected native capture is covered by fs-dispatch.
        inherit_dev = executable("resource_guest") + " --inherit-dev "
        check("native inherited capture terminal control", inherit_dev + executable("resource_guest")
              + " capture-terminal-inherited-native " + root + "/native", "PASS capture terminal ownership")
        check("guest inherited capture terminal ownership", inherit_dev + guest_run + " --diagnostics --store " + root
              + f"/store{deadline(90)} -- /bin/test capture-terminal-inherited /tmp", "PASS capture terminal ownership")
        for inherited in (False, True):
            scenario = "native-cwd-inherited" if inherited else "native-cwd"
            prefix = inherit_dev if inherited else ""
            check("native cwd control inherited=" + str(inherited), prefix + executable("resource_guest") + " "
                  + scenario + " " + root + "/native", "PASS native cwd")
            check("guest cwd capture inherited=" + str(inherited), prefix + guest_run + " --diagnostics --store " + root
                  + f"/store{deadline(90)} -- /bin/test " + scenario + " /tmp", "PASS native cwd",
                  absent_patterns=() if inherited else (r"PROBE buffer-capture pid=\d+",))
        check("native proc watch full table", executable("resource_guest") + " watch-slots "
              + root + "/native", "PASS watch paths without private FDs")
        check("guest proc watch full table", guest_run + " --diagnostics --store " + root
              + f"/store{deadline(90)} -- /bin/test watch-slots /tmp", "PASS watch paths without private FDs")

    def check_buffers():
        check("native path invocation", executable("resource_guest") + " path-invocation-native "
              + root + "/native", "PASS path invocation:")
        for entry in (0, 1):
            patterns = (r"MD_DIRECT status=[1-9]\d* open=0 fallback=0 admit=0 retry=0",
                        r"MD_BROKER cooperativeCompleted=[1-9]\d*",
                        r"MD_BROKER nativeOpen=[1-9]\d*") if entry else (
                        r"MD_DIRECT status=[1-9]\d*\b",
                        r"MD_BROKER cooperativeCompleted=0\b",)
            check(f"guest path invocation entry={entry}", guest_run + " --statistics --store "
                  + root + f"/store --env SHROOT_MACHINE_ENTRY={entry}{deadline(90)}"
                  + " -- /bin/test path-invocation /tmp", "PASS path invocation:", patterns=patterns)
        check_mutation_signals()
        check_captures()
        check("adapter stack ownership", executable("test_interception_memory"),
              "PASS adapter stacks:")
        check("adapter address-space ownership", executable("test_interception_buffers"),
              "PASS shared request buffer ownership")
        check("native buffered cwd control", executable("resource_guest") + " buffer-cwd " + root + "/native",
              "PASS buffered cwd")
        check("guest buffer lifecycle", guest_run + " --store " + root
              + f"/store{deadline(90)} -- /bin/test buffer-cwd /tmp", "PASS buffered cwd")
        check("native buffered open control", executable("resource_guest") + " buffer-open " + root + "/native",
              "PASS buffered O_PATH")
        for entry in (0, 1):
            check("guest buffered O_PATH entry=" + str(entry), guest_run + " --env SHROOT_MACHINE_ENTRY="
                  + str(entry) + " --store " + root + f"/store{deadline(90)} -- /bin/test buffer-open /tmp",
                  "PASS buffered O_PATH")
        check_buffer_descriptors()
        check_exports()
        check_returns()
        check_directories()
        for suffix in ("", "-protected"):
            check("native buffered paths" + suffix, executable("resource_guest") + " buffer-paths"
                  + suffix + " " + root + "/native", "PASS buffered paths")
            check("guest buffered paths" + suffix, guest_run + " --store " + root
                  + f"/store{deadline(90)} -- /bin/test buffer-paths" + suffix + " /tmp", "PASS buffered paths")
        for suffix in ("", "-dirfd", "-nofollow"):
            check_custody(suffix)
        check_exec_custody()
        check_proc_custody()
        check("native buffered group exit", executable("resource_guest") + " buffer-exit " + root + "/native",
              "PASS buffered group exit")
        # EVENT_WAIT: the outer bound also covers failure inside supervisor cleanup.
        # Keep high-volume syscall diagnostics outside the bounded command output;
        # otherwise successful termination can lose its required PASS marker.
        try:
            check("guest buffered group exit", guest_run + " --diagnostics --store " + root
                  + f"/store{deadline(90)} -- /bin/test buffer-exit /tmp 2>" + root + "/buffer-exit.log",
                  "PASS buffered group exit", profile_log=root + "/buffer-exit.log", watchdog=105)
        finally:
            executor.download(root + "/buffer-exit.log",
                               args.build / "buffer-exit.log", overwrite=True)
        check_cancellation()

    def check_custody(suffix):
        check("native buffered custody control" + suffix,
              executable("resource_guest") + " custody-native" + suffix + " " + root + "/native",
              "PASS terminal RPC custody")
        for entry in (0, 1):
            check(f"guest buffered custody{suffix} entry={entry}", guest_run
                  + (" --diagnostics" if args.diagnostics else "")
                  + f" --env SHROOT_MACHINE_ENTRY={entry} --store " + root
                  + f"/store{deadline(90)} -- /bin/test custody" + suffix + " /tmp",
                  "PASS terminal RPC custody")

    def check_cancellation():
        for workload in ("park", "busy"):
            for suffix in ("", "-protected"):
                # EVENT_WAIT: idle and continuously active trees must expire
                # and reap all peers; the busy group ignores graceful TERM.
                # Outer-timeout recovery has a different exit status.
                value = check("guest terminal cleanup " + workload + suffix, guest_run
                              + " --store " + root
                              + "/store --deadline-seconds 2 -- /bin/test buffer-" + workload + suffix + " /tmp",
                              "READY buffered parked group",
                              patterns=(r"guest-runtime: launch deadline expired",), exit_code=125, watchdog=15,
                              absent_patterns=(r"supervisor failure", r"cleanup deadline expired",
                                               r"lost retained memory executor"))
                match = re.search(r"^TRACEES (\d+(?: \d+){8})$", value["output"], re.MULTILINE)
                if not match:
                    raise RuntimeError("Missing exact tracee identities")
                check("all cancellation tracees reaped", "for pid in " + match[1]
                      + '; do test ! -d /proc/"$pid" || exit 1; done')

    def check_mutation_signals():
        native_metadata = native_capability('faccessat2')
        for mode in range(8):
            if native_metadata:
                check(f"native metadata signals mode={mode}", executable("resource_guest") + " metadata-signal "
                      + root + f"/native {mode}", "PASS metadata under signals:")
            check(f"guest metadata signals mode={mode}", guest_run + " --statistics --store "
                  + root + f"/store{deadline(90)} -- /bin/test metadata-signal /tmp {mode}",
                  "PASS metadata under signals:")
        for protected in range(2):
            for restart in range(2):
                for guest in (False, True):
                    command = (guest_run + " --store " + root
                               + f"/store{deadline(90)} -- /bin/test mutation-signal /tmp"
                               if guest else executable("resource_guest") + " mutation-signal " + root + "/native")
                    # EVENT_WAIT: the launch deadline bounds signal stress and cleanup.
                    check(f"mutation signals protected={protected} restart={restart} guest={guest}",
                          command + f" {protected} {restart}",
                          "PASS mutation under signals:", watchdog=105)
        for protected in range(2):
            for restart in (0, 1, 2, 3, 4, 6, 8, 14, 16, 18, 22):
                for guest in (False, True):
                    command = (guest_run + " --statistics --store " + root
                               + f"/store{deadline(90)} -- /bin/test shared-memory /tmp"
                               if guest else executable("resource_guest") + " shared-memory " + root + "/native")
                    # EVENT_WAIT: fixed shared-memory stress, bounded by the launch deadline.
                    check(f"shared memory signals protected={protected} mode={restart} guest={guest}",
                          command + f" {protected} {restart}",
                          "PASS shared memory under signals:", watchdog=105)

    def check_exec_custody():
        check("native processor controls", executable("resource_guest") + " processor-state",
              "PASS processor state:")
        check("native proc link aliases", executable("resource_guest") + " proc-exec links " + root + "/native",
              "PASS proc link aliases:")
        for entry in (0, 1):
            check(f"guest processor controls entry={entry}", guest_run
                  + f" --env SHROOT_MACHINE_ENTRY={entry} --store " + root
                  + f"/store{deadline(90)} -- /bin/test processor-state", "PASS processor state:")
        if native_capability('openat2'):
            check("native foreign executable", executable("resource_guest") + " proc-exec native " + root + "/native",
                  "PASS foreign executable selection")
        check_guest_modes(("proc-exec nested /tmp", "PASS first nested exec:"))
        for entry in (0, 1):
            for image in ("direct", "memfd", "pid"):
                check(f"guest foreign executable {image} entry={entry}", guest_run
                      + f" --env SHROOT_MACHINE_ENTRY={entry} --diagnostics --store " + root
                      + "/store" + (" --user 0" if image == "pid" else "")
                      + f"{deadline(90)} -- /bin/test proc-exec " + image + " /tmp", "PASS foreign executable selection")
        check("native exec preparation control", executable("resource_guest") + " exec-custody-native "
              + root + "/native", "PASS exec preparation custody")
        check("direct exec preparation custody", supervisor_run + f"{deadline(90)} "
              + executable("bootstrap") + " " + root + "/source /bin/test exec-custody /tmp",
              "PASS exec preparation custody")
        check("guest exec preparation custody", guest_run + " --diagnostics --store " + root
              + f"/store{deadline(90)} -- /bin/test exec-custody /tmp", "PASS exec preparation custody")

    def check_proc_custody():
        psi = int(native_capability('proc-pressure'))
        check_guest_modes((f"proc-policy {psi}", "PASS proc policy:"))
        check("native imported cwd with full table", executable("resource_guest") + " imported-cwd "
              + root + "/native", "PASS imported cwd")
        check("guest imported cwd with full table", guest_run + " --diagnostics --store " + root
              + f"/store{deadline(90)} -- /bin/test imported-cwd /tmp", "PASS imported cwd")
        if native_capability('executable-metadata'):
            check("native executable metadata with full table", executable("resource_guest") + " proc-exe-slots "
                  + root + "/native", "PASS executable metadata")
        check("guest executable metadata with full table", guest_run + " --diagnostics --store " + root
              + f"/store{deadline(90)} -- /bin/test proc-exe-slots /tmp", "PASS executable metadata")
        check("native foreign proc open with one slot", executable("resource_guest") + " proc-open-slots "
              + root + "/native", "PASS foreign proc open")
        check("guest foreign proc open with one slot", guest_run + " --diagnostics --store " + root
              + f"/store{deadline(90)} -- /bin/test proc-open-slots /tmp", "PASS foreign proc open")
        check("native foreign proc link with full table", executable("resource_guest") + " proc-link-slots "
              + root + "/native", "PASS foreign proc link")
        check("guest foreign proc link with full table", guest_run + " --diagnostics --store " + root
              + f"/store{deadline(90)} -- /bin/test proc-link-slots /tmp", "PASS foreign proc link")
        check("native proc reopen with one slot", executable("resource_guest") + " proc-reopen-slots "
              + root + "/native", "PASS proc reopen with one slot")
        check("guest proc reopen with one slot", guest_run + " --diagnostics --store " + root
              + f"/store{deadline(90)} -- /bin/test proc-reopen-slots /tmp", "PASS proc reopen with one slot")
        check("native metadata with full table", executable("resource_guest") + " metadata-slots-native "
              + root + "/native", "PASS metadata without private FDs")
        check("guest metadata with full table", guest_run + " --diagnostics --store " + root
              + f"/store{deadline(90)} -- /bin/test metadata-slots /tmp", "PASS metadata without private FDs")
        for guest in (False, True):
            check(("guest" if guest else "native") + " umask custody",
                  (guest_run + " --diagnostics --store " + root
                     + f"/store{deadline(90)} -- /bin/test umask-custody /tmp" if guest
                     else executable("resource_guest") + " umask-custody-native " + root + "/native"),
                  "PASS umask custody")
        check("native proc snapshot control", executable("resource_guest") + " proc-custody-native "
              + root + "/native", "PASS proc snapshot custody")
        check("guest proc snapshot custody", guest_run + " --diagnostics --store " + root
              + f"/store{deadline(90)} -- /bin/test proc-custody /tmp", "PASS proc snapshot custody")
        check("guest proc snapshot semantics", guest_run + " --diagnostics --store " + root
              + f"/store{deadline(90)} -- /bin/test proc-snapshot /tmp", "PASS proc snapshots")
        for label, command in (("native", executable("resource_guest")),
                               ("guest", guest_run + " --store " + root + "/store -- /bin/test")):
            check(label + " proc metadata with queued rights", command + " proc-metadata-quota /tmp",
                  "PASS proc metadata with queued rights")
        check("native mount snapshot O_PATH", executable("resource_guest") + " proc-mount-paths "
              + root + "/native", "PASS mount snapshot O_PATH")
        check("guest mount snapshot O_PATH", guest_run + " --diagnostics --store " + root
              + f"/store{deadline(90)} -- /bin/test proc-mount-paths /tmp", "PASS mount snapshot O_PATH")

    def check_exports():
        check("native metadata export control", executable("resource_guest") + " metadata-export-native "
              + root + "/native", "PASS metadata export custody")
        check("relative root alias", "ln -s source " + root + "/source-alias")
        check("direct retained root descriptor", supervisor_run + " --diagnostics "
              + executable("bootstrap") + " " + root + "/source-alias /bin/test retained-root-open /tmp",
              "PASS retained root open")
        check("direct guest protected metadata export", "SHROOT_TEST_CAPTURE_FALLBACK=1 "
              + supervisor_run + " --diagnostics "
              + executable("bootstrap") + " " + root + "/source-alias /bin/test metadata-export /tmp",
              "PASS metadata export custody",
              patterns=(r"SHROOT_CAPTURE_PROFILE host-only pidfd-getfd=denied descriptors=0,900",))
        for entry in (0, 1):
            check(f"managed guest protected metadata export entry={entry}", guest_run
                  + f" --env SHROOT_MACHINE_ENTRY={entry} --user 0:0 --diagnostics --store " + root
                  + f"/store{deadline(90)} -- /bin/test metadata-export-managed /tmp", "PASS metadata export custody")
        check("native protected export control", executable("resource_guest") + " buffer-export-native "
              + root + "/native", "PASS protected export")
        for entry in (0, 1):
            check(f"guest protected export entry={entry}", guest_run
                  + f" --env SHROOT_MACHINE_ENTRY={entry} --env SHROOT_TEST_CAPTURE_FALLBACK=1 --diagnostics --store " + root
                  + f"/store{deadline(90)} -- /bin/test buffer-export /tmp", "PASS protected export",
                  patterns=(r"SHROOT_CAPTURE_PROFILE host-only pidfd-getfd=denied descriptors=0,900",))

    def check_returns():
        check("native protected return control", executable("resource_guest") + " buffer-return-native "
              + root + "/native", "PASS protected return")
        for entry in (0, 1):
            check(f"guest protected descriptor return entry={entry}", guest_run
                  + f" --env SHROOT_MACHINE_ENTRY={entry} --env SHROOT_TEST_CAPTURE_FALLBACK=1 --diagnostics --store " + root
                  + f"/store --bind /dev /attached{deadline(90)} -- /bin/test buffer-return /tmp", "PASS protected return",
                  patterns=(r"SHROOT_CAPTURE_PROFILE host-only pidfd-getfd=denied descriptors=0,900",))

    def check_directories():
        check("merged provider directory paging", executable("fs_dispatch") + " --provider-directory "
              + root + "/provider-directory", "PASS provider directory:")
        check("native directory copy", executable("resource_guest") + " buffer-directory "
              + root + "/native", "PASS protected directory copy")
        for enabled, mode in enumerate(('base', 'lazy')):
            check(f"guest directory copy {mode}", guest_run + (" --diagnostics" if args.diagnostics else "")
                  + f" --env SHROOT_MACHINE_ENTRY={enabled} --env SHROOT_TEST_REPORT_ENTRY=1 --store " + root
                  + f"/store{deadline(90)} -- /bin/test buffer-directory /tmp",
                  "PASS protected directory copy", entry_mode=mode)

    def check_origin_guest():
        check("guest capsule send and receive", shlex.join([executable("fs_dispatch"),
              "--ipc-origin-guest", root + "/ipc-store", guest_run]),
              "PASS guest capsule receive mode=14 protected=5",
              patterns=(r"SHROOT_CAPTURE_PROFILE host-only pidfd-getfd=denied descriptors=0,900",))

    def check_ipc_custody(fixture, run):
        for name, argv in custody_cases([fixture, "--custody-native"], run + ["--custody"]):
            check(name, shlex.join(argv), "PASS IPC caller custody")

    def check_guest_program(name, binary, marker, *, launcher=(), arguments=(), binding=()):
        source, store = root + "/" + name + "-source", root + "/" + name + "-store"
        directories=[source + "/bin", source + "/tmp"]
        if binding:
            directories.append(source + "/attached")
        check(name + " fixture directories", shlex.join(["mkdir", "-p", *directories]))
        check(name + " fixture image", shlex.join(["cp", executable(binary), source + "/bin/test"]))
        check(name + " fixture import", shlex.join([executable("service"), "--import", source, store]))
        for enabled, mode in enumerate(("base", "lazy")):
            check("guest " + name + " " + mode, shlex.join([
                *launcher, guest_run, "--user", "0:0", "--store", store, *binding,
                "--env", f"SHROOT_MACHINE_ENTRY={enabled}", "--env", "SHROOT_TEST_REPORT_ENTRY=1",
                *args.launch_deadline(60), "--", "/bin/test", *arguments]),
                marker, entry_mode=mode)

    def check_ancillary(origins_only=False):
        fixture = executable("ipc_credentials_guest")
        check("native non-Unix ancillary control", fixture + " --nonunix-rights", "PASS non-Unix ancillary send")
        check("ancillary directories", "mkdir -p " + root + "/ipc-source/bin " + root + "/ipc-source/tmp " + root + "/ipc-source/attached")
        check("ancillary root permissions", "chmod 755 " + root + "/ipc-source " + root + "/ipc-source/bin")
        check("ancillary tmp permissions", "chmod 1777 " + root + "/ipc-source/tmp")
        check("ancillary image", "cp " + fixture + " " + root + "/ipc-source/bin/test")
        check("ancillary import", executable("service") + " --import "
              + root + "/ipc-source " + root + "/ipc-store --preserve-ownership")
        if origins_only:
            check_origin_guest()
            return
        run = [guest_run, "--store", root + "/ipc-store",
               "--user", "0:0", *args.launch_deadline(90), "--", "/bin/test"]
        if args.diagnostics:
            run.insert(1, "--diagnostics")
        if args.case == "ipc-custody":
            check_ipc_custody(fixture, run)
            return
        control = check("native Unix address output", fixture + " --address-output basic",
                        "PASS Unix address output")
        order = re.search(r"^SHROOT_ADDRESS_FIRST_WRITE (length|address)$", control["output"], re.M)[1]
        check("native Unix address listeners", fixture + " --address-output listeners",
              "PASS Unix address listeners")
        for spelling in range(5):
            for message in range(2):
                check(f"native Unix address reuse spelling={spelling} message={message}",
                      fixture + f" --address-output reuse {spelling} {message}",
                      f"PASS Unix address reuse spelling={spelling} message={message}")
        check("native Unix ancillary span", fixture + " --control-span", "PASS Unix control span")
        for entry in (0, 1):
            claimed = run[:1] + ["--env", f"SHROOT_MACHINE_ENTRY={entry}"] + run[1:]
            paths = claimed[:1] + ["--env", "SHROOT_TEST_ADDRESS_FIRST_WRITE=" + order] + claimed[1:]
            check(f"guest Unix address output entry={entry}",
                  shlex.join(paths + ["--address-output", "basic"]), "PASS Unix address output")
            check(f"guest Unix address listeners entry={entry}",
                  shlex.join(claimed + ["--address-output", "listeners"]),
                  "PASS Unix address listeners")
            for spelling in range(5):
                for message in range(2):
                    check(f"guest Unix address reuse entry={entry} spelling={spelling} message={message}",
                          shlex.join(claimed + ["--address-output", "reuse", str(spelling), str(message)]),
                          f"PASS Unix address reuse spelling={spelling} message={message}")
            check(f"guest socket paths entry={entry}", shlex.join(paths + ["--socket-paths"]),
                  "PASS socket paths:")
            check(f"guest Unix ancillary span entry={entry}",
                  shlex.join(claimed + ["--control-span"]), "PASS Unix control span")
            if args.case != "ipc-paths":
                routed = claimed[:1] + ["--network", "routed"] + claimed[1:]
                for profile, launch in (("direct", claimed), ("routed", routed)):
                    check(f"{profile} UDP ancillary, peer address and TCP short send entry={entry}",
                          shlex.join(launch + ["--nonunix-rights"]), "PASS non-Unix ancillary send")
                check(f"guest claimed PID entry={entry}", shlex.join(claimed + ["--claimed-process"]),
                      "PASS claimed process:")
        if args.case == "ipc-paths":
            return
        for mode in range(34):
            for guest in (False, True):
                check(f"filtered socket IO {mode} guest={guest}",
                      shlex.join((run if guest else [fixture]) + ["--io", str(mode)]),
                      f"PASS filtered socket IO mode={mode}")
        check("guest ancillary semantics", shlex.join(run), "PASS connection snapshots:")
        check("native consumer boundary", shlex.join([fixture, "--boundary-fixture",
              guest_run, root + "/ipc-store"]),
              "PASS guest native boundary mode=3 protected=1")
        check("addressed destinations", "mkdir -p " + root + "/addressed")
        check("guest addressed sends", shlex.join([fixture, "--address-fixture", guest_run,
              root + "/ipc-store", root + "/addressed"]), "PASS addressed send custody:")
        check_origin_guest()
        check_ipc_custody(fixture, run)
        for name, prefix, directory in (("native", [fixture], root + "/ipc-source/tmp"),
                                        ("guest", run, "/tmp")):
            check(f"{name} concurrent directory rights", shlex.join(prefix + ["--connected-rights", directory]),
                  "PASS overlapping Unix connections and directory rights")
            check(f"{name} queued rights and fresh connection", shlex.join(prefix + ["--queued-connect", directory]),
                  "PASS leader and thread connect with queued directory rights")

    resource_cases = {
        "cgroup-bpf": check_cgroup_bpf,
        "namespaces": check_namespaces, "mount-namespace": check_namespaces,
        "pid-namespace": check_pid_namespace, "device-binds": check_devices,
        "proc-fifo-names": check_proc_fifo_names,
        "descriptor-metadata": check_descriptor_metadata,
        "devpts": check_devpts, "memfd-views": check_memfd_views,
        "mount-capacity": check_mount_capacity, "mount-fdinfo": check_mount_fdinfo,
        "mount-flags": check_mount_flags,
        "tmpfs": check_tmpfs,
        "mqueue": lambda: check_guest_modes(("mqueue", "PASS guest mqueue:")),
        "kernel-smoke": check_kernel_workflows, "kernel-baseline": check_kernel_workflows,
    }
    try:
        check("isolated staging", "chmod 700 " + root)
        names = ("fd_handoff",) if args.case in ("fd-handoff", "fd-parcel", "fd-messages") else (
            "bootstrap", "supervisor", "run", "service", "resource_guest", "root_guest",
            "test_task_resources", "test_inodes", "test_mounts", "test_credentials", "test_rpc", "test_snapshot", "fd_handoff", "test_ipc_peer")
        if args.case in resource_cases or args.case in ("fd-range", "native-name-events", "launch-cancel",
                         "proc-custody", "exec-custody", "fd-custody", "fd-custody-dirfd",
                         "fd-custody-nofollow", "fs-buffer", "fs-signals", "fs-results", "fs-export",
                         "fs-return", "fs-directory", "fs-capture", "xattr", "restricted-descriptors"):
            names = ("bootstrap", "supervisor", "run", "service", "resource_guest")
        if args.case in ("fs-buffer", "fs-directory"):
            names += ("fs_dispatch",)
        if args.case in ("all", "fs-buffer"):
            names += ("test_interception_memory", "test_interception_buffers")
        if args.case in ("all", "namespaces", "mount-namespace", "pid-namespace"):
            names += ("test_pid_namespace",)
        if args.case == "all":
            names += ("test_open_job", "fs_dispatch", "test_launch_registry", "ipc_credentials_guest", "ipc_io_job", "fd_observation", "task_helper_fd", "test_native_mounts", "file_metadata", "event_signal", "test_svc_machine_signal")
            names += ("control_event", "wait_guest")
        if args.case in ("control-event", "wait-fast-paths"):
            names = ("wait_guest", "bootstrap", "supervisor", "run", "service")
            if args.case == "control-event":
                names += ("control_event", "fd_filter_remote")
        elif args.case == "all":
            names += ("fd_filter_remote",)
        if args.case == "fd-observation":
            names = ("fd_observation", "task_helper_fd")
        if args.case in ("ipc-ancillary", "ipc-origin-guest", "ipc-paths", "ipc-custody"):
            names = ("bootstrap", "supervisor", "run", "service", "ipc_credentials_guest")
            if args.case in ("ipc-ancillary", "ipc-custody"):
                names += ("ipc_io_job",)
            if args.case in ("ipc-ancillary", "ipc-origin-guest"):
                names += ("fs_dispatch",)
        if args.case in ("cgroup", "kernel-baseline"):
            names = ("bootstrap", "supervisor", "run", "service", "resource_guest", "test_task_resources")
        if args.case in ("all", "kernel-baseline"):
            names += ("kernel_baseline", "capabilities")
        if args.case == "open-job":
            names = ("test_open_job",)
        if args.case == "fd-lifecycle":
            names = ("fd_lifecycle",)
        if args.case == "mapping-task":
            names = ("mapping_task",)
        if args.case == "private-memory":
            names = ("bootstrap", "supervisor", "run", "service", "jit_memory", "task_quiesce", "test_interception_buffers", "test_svc_patch", "fs_dispatch")
        if args.case == "fs-dispatch":
            names = ("fs_dispatch", "test_interception_buffers")
        if args.case == "fs-provider":
            names = ("fs_dispatch",)
        if args.case in ("input-session", "kmsg", "watch-registration"):
            names = ("bootstrap", "supervisor", "run", "service")
            if args.case == "input-session":
                names += ("fs_dispatch",)
        if args.case in ("all", "input-session"):
            names += ("test_input_guest",)
        if args.case in ("all", "kmsg"):
            names += ("kmsg_guest",)
        if args.case in ("all", "watch-registration"):
            names += ("watch_guest",)
        if args.case == "rpc":
            names = ("test_rpc",)
        if args.case == "stores":
            names = ("test_mounts", "test_inodes", "test_snapshot", "test_native_mounts", "test_durability")
        if args.case in ("all", "stores"):
            names += ("test_schema", "test_publication", "test_native_leaf", "test_image_layer", "image")
        if args.case == "durability":
            names = ("bootstrap", "supervisor", "run", "service")
        if args.case in ("all", "durability"):
            names += ("test_durability", "durability_guest")
        if args.case in ("mount-policy", "mount-graph", "inode-custody", "origin-transfer", "transient-store"):
            names = ("test_mounts",)
        if args.case == "ipc-peer":
            names = ("test_ipc_peer", "fs_dispatch", "test_launch_registry")
        if args.case == "ipc-origins":
            names = ("fs_dispatch",)
        if args.case == "ofd-order":
            names = ("test_task_resources",)
        if args.case == "pidfd-table":
            names = ("pidfd_table",)
        if args.case == "event-fairness":
            names = ("bootstrap", "supervisor", "run", "service")
        if args.case in ("all", "event-fairness"):
            names += ("event_fairness", "task_wait", "task_wait_live", "pending")
        if args.case == "supervisor-state":
            names = ()
        if args.case in ("all", "supervisor-state", "private-memory"):
            names += ("supervisor_state", "test_seccomp_policy", "test_host_open", "test_host_policy", "test_signal_delivery")
        if args.case == "robust-futex":
            names = ("test_robust_futex",)
        elif args.case == "all":
            names += ("test_robust_futex",)
        for name in names:
            file = "libshroot_guest_" + name + ".so"
            executor.upload(args.build / file, root + "/" + file)
        if args.executor != 'app':
            check("prepare fixtures", "chmod 700 " + root + "/*.so")
        if profile.options:
            if 'supervisor' not in names:
                raise ValueError('This component-only suite has no supervised launches; use kernel-baseline for host components')
            profile.prepare(lambda argv: check('kernel profile admission', shlex.join(argv))['output'],
                            executable("supervisor"))
        if args.case in ("all", "robust-futex"):
            check("robust futex cursor", executable("test_robust_futex"), "PASS robust futex cursor:")
            for case in ("exit", "kill", "exec", "exec-fault", "exec-real-first", "exec-private-first", "exec-directed",
                         "subreaper-exit", "subreaper-kill", "subreaper-ignore", "subreaper-nochildwait",
                         "subreaper-readers", "subreaper-readers-kill", "subreaper-reader-reap"):
                check("robust executor " + case, executable("test_robust_futex") + " --native " + case,
                      "PASS robust executor: " + case + ",")
            if args.case == "robust-futex":
                return
        if args.case in ("all", "supervisor-state", "private-memory"):
            check("host policy admission", executable("test_host_policy") + ' ' + shlex.quote(root),
                  "PASS native/Android identity admission and scoped host access")
            check("host path resolution", executable("test_host_open"),
                  "PASS host open resolution:")
            check("signal delivery", executable("test_signal_delivery"),
                  "PASS signal delivery:")
            check("seccomp policy ownership", executable("test_seccomp_policy"),
                  "PASS filter installation:", patterns=(r"PASS immutable capture transport:",))
            check("supervisor state ownership", executable("supervisor_state"),
                  "PASS supervisor completed open:", patterns=(r"PASS supervisor admission:",
                  r"PASS supervisor repair deferral:", r"PASS supervisor accounting:",
                  r"PASS memory repair preparation:",
                  r"PASS filter publication:",
                  r"PASS notification completion: six kernel cancellation/reentry orders",
                  r"PASS notification bind: live lazy patch"))
            if args.case == "supervisor-state":
                return
        if args.case in ("all", "stores"):
            check("archive hardlink dependencies", executable("test_image_layer") + " "
                  + root + "/image-layer-unit", "PASS image hardlinks: linear dependency resolution")
            check("storage schema", executable("test_schema") + " " + root + "/schema-unit",
                  "PASS maintenance fails busy; ordinary admission waits for the complete schema upgrade")
            inspection = check("all-scope source inspection", executable("image") + " inspect "
                               + root + "/schema-unit/inspection")
            sources = json.loads(inspection["output"])["sources"]
            assert len(sources) == 2 and {item["path"] for item in sources} == {
                "../fresh/objects", "../revision-1/objects"}
            spec = importlib.util.spec_from_file_location("oci_fixtures", Path(__file__).with_name("test_oci.py"))
            fixtures = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(fixtures)
            with tempfile.TemporaryDirectory(prefix="md-backup-fixture-") as staging:
                archive = Path(staging) / "frozen.tar"
                layout=fixtures.Layout(Path(staging)/"layout", [[
                    ('file', 'file', b'contents', 0o640, 0, 0), ('alias', 'hard', 'file'),
                    ('native', 'file', b'native', 0o6750, 42, 43)]])
                archive.write_bytes(layout.archive(fixtures.snapshot_annotations()))
                executor.upload(archive, root + "/frozen.tar")
            check("independent OCI snapshot restore", executable("image") + " restore "
                  + root + "/frozen.tar " + root + "/frozen-restored")
            check("independent OCI snapshot contents", executable("test_schema") + " --check-oci-backup "
                  + root + "/frozen-restored", "PASS independent OCI metadata survives portable backup")
            check("historical storage backup", executable("image") + " backup "
                  + root + "/schema-unit/revision-2 " + root + "/historical.tar.zst")
            check("historical storage restore", executable("image") + " restore "
                  + root + "/historical.tar.zst " + root + "/historical-restored")
            check("historical portable metadata", executable("test_schema") + " --check-history-backup "
                  + root + "/historical-restored", "PASS historical metadata and attributes survive portable backup")
            check("native inode publication", executable("test_publication")
                  + " " + root + "/publication-unit",
                  "PASS promoted body enters existing shared-source snapshots and COW", watchdog=90)
            check("native leaf ownership", executable("test_native_leaf")
                  + " " + root + "/native-leaf-unit",
                  "PASS promotion and COW retain private host metadata", watchdog=90)
            check("native metadata backup", executable("image") + " backup "
                  + root + "/native-leaf-unit/store " + root + "/native-leaf.tar.zst")
            check("native metadata restore", executable("image") + " restore "
                  + root + "/native-leaf.tar.zst " + root + "/native-leaf-restored")
            check("native metadata portable archive", executable("test_native_leaf") + " --check-backup "
                  + root + "/native-leaf-restored", "PASS real backup/restore retains logical ownership")
            check("hybrid namespace backup", executable("image") + " backup "
                  + root + "/native-leaf-unit/host/hybrid " + root + "/hybrid.tar.zst")
            check("hybrid namespace restore", executable("image") + " restore "
                  + root + "/hybrid.tar.zst " + root + "/hybrid-restored")
            check("hybrid namespace portable archive", executable("test_native_leaf") + " --check-hybrid-backup "
                  + root + "/hybrid-restored", "PASS backup materializes unpromoted native names")
        if args.case in ("all", "stores", "durability"):
            check("storage durability", executable("test_durability") + " " + root + "/durability-unit",
                  "PASS sealed image durability and snapshot-local allocation reserve")
        if args.case in ("all", "durability"):
            check("durability source", "mkdir -p " + root + "/durability-source/bin "
                  + root + "/durability-source/tmp " + root + "/durability-source/attached " + root + "/durability-attached")
            check("durability image", "cp " + executable("durability_guest") + " "
                  + root + "/durability-source/bin/test")
            for mode in ("plain", "protected"):
                store = root + "/durability-" + mode
                check("durability import " + mode, executable("service") + " --import "
                      + root + "/durability-source " + store)
                check("guest durability " + mode, shlex.join([guest_run, "--user", "0:0",
                      "--bind", root + "/durability-attached", "/attached", "--store", store,
                      *args.launch_deadline(90), "--", "/bin/test", mode]), "PASS guest durability calls:")
            if args.case == "durability":
                return
        if args.case in ("all", "control-event"):
            check("remote FD filter admission", executable("fd_filter_remote"),
                  "PASS remote FD filter:", watchdog=40)
            check("control event ownership", executable("control_event"),
                  "PASS mixed native wakeups and coalesced generations", watchdog=60)
        if args.case in ("all", "control-event", "wait-fast-paths"):
            check("wait fixture directories", "mkdir -p " + root + "/wait-source/bin")
            check("wait fixture image", "cp " + executable("wait_guest") + " " + root + "/wait-source/bin/waits")
            check("wait fixture import", executable("service") + " --import "
                  + root + "/wait-source " + root + "/wait-store")
            for mode in ("0", "1", "post-0", "post-1"):
                filtered = int(mode[-1])
                check("native wait control " + mode, executable("wait_guest") + " "
                      + mode + " --native-control", "PASS native wait fast paths")
                # Only the native control may lack epoll_pwait2. The guest
                # must complete every iteration, including under guest policy.
                value = check("guest wait fast paths " + mode, guest_run
                      + " --env SHROOT_MACHINE_ENTRY=1 --env SHROOT_TEST_REPORT_ENTRY=1 --statistics --store "
                      + root + f"/wait-store{deadline(30)} " + ("--diagnostics " if args.diagnostics else "")
                      + "-- /bin/waits " + mode,
                      f"PASS native wait fast paths filtered={filtered} iterations=10000 epoll_pwait2=ready",
                      entry_mode='lazy')
                # Count every crossing, not just stops. A constant allow may
                # stay in the kernel; a local probe need not visit the broker.
                counts = {}
                for nr, trace, notifications in re.findall(
                        r'MD_SYSCALL nr=(\d+) trace=(\d+) notification=(\d+)', value['output']):
                    counts[int(nr)] = int(trace) + int(notifications)
                for nr, entries in re.findall(r'MD_ENTRY_SYSCALL nr=(\d+) calls=(\d+)', value['output']):
                    counts[int(nr)] = counts.get(int(nr), 0) + int(entries)
                assert counts.get(20) == 2, counts  # epoll_create1
                if mode.startswith("post-"):
                    # The two signalfd registrations require target admission.
                    # Allow cold site discovery, one table decision and the
                    # three explicit checks after restoring a provider.
                    assert all(counts.get(nr, 0) <= 6 for nr in (72, 73)), counts
                else:
                    assert all(not counts.get(nr) for nr in (21, 22, 72, 73)), counts
                assert counts.get(441, 0) <= 1, counts  # cold epoll_pwait2 discovery
                if filtered:
                    local = [int(n) for n in re.findall(r'"filteredCompleted":(\d+)', value['output'])]
                    assert local and max(local) >= 9999, value['output']
                    executions = re.search(r'MD_EXECUTION taskEntries=(\d+) completed=(\d+)', value['output'])
                    contexts = sum(map(int, re.findall(r'MD_EXECUTION_CONTEXT reason=\w+ calls=(\d+)', value['output'])))
                    kernel = re.search(r'MD_EXECUTION_NATIVE calls=(\d+)', value['output'])
                    assert executions and kernel and int(executions[2]) > 0, value['output']
                    assert int(executions[1]) == int(executions[2]) + contexts, value['output']
                    assert int(kernel[1]) <= int(executions[1]), value['output']
            if args.case in ("control-event", "wait-fast-paths"):
                return
        if args.case == "all":
            check("file metadata ABI", executable("file_metadata"), "PASS file metadata:")
            check("event signals", executable("event_signal"), "PASS event signal:")
            check("native alias signal continuation", executable("test_svc_machine_signal"),
                  "PASS native alias signal commit:")
        if args.case in ("all", "event-fairness"):
            check("pending continuations", executable("pending"),
                  "PASS pending continuations")
            check("task event selection", executable("task_wait"),
                  "PASS task event selection")
            check("live task event collection", executable("task_wait_live") + " --live",
                  "PASS live wait collection")
            check("sparse task event collection", executable("task_wait_live") + " --idle",
                  "PASS live wait collection")
            check("small task event collection", executable("task_wait_live") + " --small",
                  "PASS live wait collection")
            check("collected task cancellation", executable("task_wait_live") + " --cancel",
                  "PASS collected cancellation")
            for workload in ("", "descriptors", "birth"):
                check("native event fairness " + workload, executable("event_fairness") + " " + workload,
                      "PASS worker completions under continuous ptrace stops")
            check("event fairness source", "mkdir -p " + root + "/fair-source/bin " + root + "/fair-source/tmp")
            check("event fairness image", "cp " + executable("event_fairness") + " " + root + "/fair-source/bin/test")
            check("event fairness access", "chmod 755 " + root + "/fair-source "
                  + root + "/fair-source/bin " + root + "/fair-source/bin/test "
                  + root + "/fair-source/tmp")
            check("event fairness import", executable("service") + " --import "
                  + root + "/fair-source " + root + "/fair-store --preserve-ownership")
            for user in ("0:0", "1000:1000"):
                for workload in ("", "descriptors", "birth", "birth-namespace", "helpers"):
                    check("guest event fairness " + user + " " + workload, guest_run
                          + " " + ("--diagnostics " if args.diagnostics else "")
                          + "--user " + user + " --store "
                          + root + f"/fair-store{deadline(20)} -- /bin/test " + workload,
                          "PASS worker completions under continuous ptrace stops", watchdog=25)
            if args.case == "event-fairness":
                return
        if args.case == "private-memory":
            check("task quiescence", executable("task_quiesce"), "PASS task quiescence")
            check("resident entry admission", executable("test_svc_patch"), "PASS SVC planner")
            check("private mapping ownership", executable("test_interception_buffers"),
                  "PASS shared request buffer ownership")
            check("namespace worker quiescence", executable("fs_dispatch") + " --worker-pause " + root + "/worker-pause",
                  "PASS worker quiescence")
            native = check("native private-memory preparation", executable("jit_memory") + " " + root,
                           "PASS policy matrix and rejected-replacement regressions")
            # The executor, not the Python host, determines the mapping granule.
            page_size, = re.findall(r"(?m)^uid=\d+ page=([1-9]\d*)\r?$", native["output"])
            check("private-memory fixture directories", "mkdir -p " + root + "/source/tmp " + root + "/source/bin")
            check("private-memory fixture image", "cp " + executable("jit_memory") + " " + root + "/source/bin/test")
            check("private-memory fixture access", "chmod 755 " + root + "/source " + root + "/source/bin " + root + "/source/bin/test")
            check("private-memory temporary directory", "chmod 1777 " + root + "/source/tmp")
            check("private-memory fixture import", executable("service") + " --import " + root + "/source " + root + "/store --preserve-ownership")
            check("guest private-memory preparation", guest_run + " --diagnostics --user 1000:1000 --store "
                  + root + f"/store{deadline(60)} -- /bin/test /tmp",
                  "PASS policy matrix and rejected-replacement regressions",
                  patterns=(r"PROBE memory-access pid=\d+ result=0",
                            r"PROBE memory-backing pid=\d+ fd=\d+ retained=1 result=0"))
            check("automatic private-file JIT", guest_run + " --diagnostics --user 1000:1000 --store "
                  + root + f"/store{deadline(60)} -- /bin/test --automatic",
                  "PASS automatic private-file JIT",
                  patterns=(rf"PROBE memory-repair pid=\d+ address=0x[0-9a-f]+ size={page_size} pages=1 result=0\b",))
            for entry in (0, 1):
                check(f"private-file JIT with SysV memory entry={entry}",
                      guest_run + " --diagnostics --user 1000:1000 --store "
                      + root + "/store --env SHROOT_MACHINE_ENTRY=" + str(entry)
                      + f"{deadline(60)} -- /bin/test --automatic-shm",
                      "PASS private-file JIT with SysV attachment, fork and native unmap",
                      patterns=(r"PROBE memory-repair .* result=0",))
            check("automatic concurrent private-file JIT", guest_run + " --diagnostics --user 1000:1000 --store "
                  + root + f"/store{deadline(60)} -- /bin/test --automatic-threads",
                  "PASS automatic concurrent private-file JIT: protected=1")
            check("automatic private-file JIT during vfork", guest_run + " --diagnostics --user 1000:1000 --store "
                  + root + f"/store{deadline(60)} -- /bin/test --automatic-vfork",
                  "PASS automatic private-file JIT with a kernel-blocked vfork parent: exec=1",
                  patterns=(r"vfork parent: exec=0", r"CLONE_VM process: exec=0", r"CLONE_VM process: exec=1"))
            for name, writer in (("process", 0), ("remote", 1), ("mem-fd", 2)):
                scope = "launch" if writer == 2 else "address-space"
                patterns = [rf"PROBE memory-repair .* result=0 scope={scope}"]
                if not writer:
                    patterns.append(r"PROBE memory-repair .* scope=address-space otherEvents=[1-9][0-9]*")
                elif writer == 2:
                    patterns.extend(rf"independent process: writer={mode} completed=[1-9][0-9]*"
                                    for mode in (3, 4))
                for entry in ((0, 1) if writer == 2 else (1,)):
                    check(f"automatic private-file JIT with {name} entry={entry}",
                          guest_run + " --diagnostics --user 1000:1000 --store "
                          + root + "/store --env SHROOT_MACHINE_ENTRY=" + str(entry)
                          + f"{deadline(60)} -- /bin/test --automatic-" + name,
                          f"PASS automatic private-file JIT with independent process: writer={writer}",
                          patterns=tuple(patterns))
            check("failed proc-memory opens do not widen JIT quiescence",
                  guest_run + " --diagnostics --user 1000:1000 --store "
                  + root + f"/store{deadline(60)} -- /bin/test --automatic-failed-mem",
                  "PASS failed proc-memory opens:",
                  patterns=(r"PROBE memory-repair .* result=0 scope=address-space",
                            r"PROBE memory-open-result .* result=-20 tracked=1",
                            r"PASS automatic private-file JIT with independent process: writer=0"),
                  absent_patterns=(r"scope=launch",))
            return
        if args.case in ("all", "fs-dispatch", "fs-directory"):
            check("broker directory notification ownership", executable("fs_dispatch") + " --broker-directory "
                  + root + "/broker-directory", "PASS broker directory notification ownership")
        if args.case in ("all", "fs-provider"):
            check("provider lookup and continuation ownership", executable("fs_dispatch") + " --fuse-device "
                  + root + "/provider-store", "PASS FUSE device: typed authority")
            if args.case == "fs-provider":
                return
        if args.case in ("all", "input-session"):
            check("device events and input lifetime", executable("fs_dispatch") + " --input "
                  + root + "/input-store", "PASS input transport, discovery")
            check_guest_program("uinput", "test_input_guest", "PASS guest uinput:",
                         launcher=(executable("fs_dispatch"), "--input-guest"), arguments=("--events",))
            if args.case == "input-session":
                return
        if args.case in ("all", "kmsg"):
            check_guest_program("kmsg", "kmsg_guest", "PASS kmsg:")
            if args.case == "kmsg":
                return
        if args.case in ("all", "watch-registration"):
            native = root + "/watch-native"
            check("watch native directory", shlex.join(["mkdir", "-p", native]))
            check_guest_program("watch", "watch_guest", "PASS watch registration:",
                                arguments=("registration", "/attached"), binding=("--bind", native, "/attached"))
            if args.case == "watch-registration":
                return
        if args.case == "restricted-descriptors":
            prepare_resource_image(attached=True)
            for enabled, mode in enumerate(('base', 'lazy')):
                check(f"restricted descriptor IO and policy {mode}",
                      guest_run + f" --env SHROOT_MACHINE_ENTRY={enabled} --env SHROOT_TEST_REPORT_ENTRY=1"
                      + " --user 0:0 --store " + root
                      + f"/store{deadline(30)} -- /bin/test restricted-descriptors /tmp",
                      "PASS restricted proc-root preserves typed IO, reused descriptor IO, mutation and flags",
                      entry_mode=mode)
            return
        if args.case in ("all", "fd-observation"):
            check("native FD table observation", executable("fd_observation"),
                  "PASS native FD table observation and terminal custody")
            check("production FD table helper", executable("task_helper_fd") + " " + shlex.quote(root),
                  "PASS production FD table helper custody and cancellation")
            if args.case == "fd-observation":
                return
        if args.case == "ipc-origin-guest":
            check_ancillary(origins_only=True)
            return
        if args.case in ("all", "ipc-ancillary", "ipc-custody"):
            check("native IO interruption and custody", executable("ipc_io_job"),
                  "PASS native IO interruption, completion race and FD custody")
        if args.case in ("all", "ipc-ancillary", "ipc-paths", "ipc-custody"):
            check_ancillary()
            if args.case != "all":
                return
        if args.case == "mount-policy":
            check("shared mount policy", executable("test_mounts") + " --mount-policy " + root + "/policy",
                  "PASS mount policy exec peers", absent_patterns=(r"assertion .* failed",))
            return
        if args.case == "transient-store":
            check("temporary filesystem custody", executable("test_mounts") + " --transient-store " + root + "/transient",
                  "PASS transient store: queued rights outlive publisher",
                  absent_patterns=(r"assertion .* failed",))
            return
        if args.case == "mount-graph":
            check("portable mount graph", executable("test_mounts") + " --mount-graph " + root + "/graph",
                  "PASS mount graph exec peers", absent_patterns=(r"assertion .* failed",))
            return
        if args.case == "inode-custody":
            check("portable inode custody", executable("test_mounts") + " --inode-custody " + root + "/custody",
                  "PASS portable inode custody", absent_patterns=(r"assertion .* failed",))
            return
        if args.case == "origin-transfer":
            check("portable message origins", executable("test_mounts") + " --origin-transfer " + root + "/origins",
                  "PASS portable message origins",
                  patterns=(r"PASS immutable FD bundles:", r"PASS authenticated capsule:",
                            r"PASS unknown capsule:", r"PASS discarded capsule:", r"PASS capsule rollback:"),
                  absent_patterns=(r"assertion .* failed",))
            return
        if args.case in ("all", "ipc-peer", "ipc-origins"):
            check("asynchronous IPC origin transfer", executable("fs_dispatch") + " --ipc-origins " + root + "/origin-store",
                  "PASS asynchronous IPC origin transfer", absent_patterns=(r"assertion .* failed",))
            if args.case == "ipc-origins":
                return
        if args.case in ("all", "ipc-peer"):
            check("launch registry lifetime", executable("test_launch_registry"),
                  "PASS launch ownership")
            check("private IPC peer negotiation", executable("test_ipc_peer") + " " + root + "/peer",
                  "PASS private IPC peer negotiation")
            check("asynchronous IPC peer admission", executable("fs_dispatch") + " --ipc-peer " + root + "/peer-store",
                  "PASS asynchronous IPC peer admission")
            if args.case == "ipc-peer":
                return
        if args.case in ("all", "stores"):
            check("native mount invalidation", executable("test_native_mounts"),
                  "PASS native mount snapshots:")
        if args.case == "stores":
            for name in ("mounts", "inodes", "snapshot"):
                check(name + " model", executable("test_" + name) + " " + root + "/model-" + name,
                      absent_patterns=(r"assertion .* failed",))
            return
        if args.case in ("all", "kernel-baseline"):
            # These controls install their own fault filters and ceilings.
            # Do not stack the selected workload profile or claim their receipts.
            control = KernelProfile('native')
            check("mandatory capability admission", executable("capabilities") + " "
                  + executable("supervisor") + " " + executable("bootstrap"),
                  "PASS capability isolation", kernel=control)
            check("exact task kernel baseline", executable("kernel_baseline"),
                  "PASS exact task kernel baseline", kernel=control)
            _, ceiling = profile.comparison()
            component = KernelProfile(ceiling, standalone=True)
            command = executable("kernel_baseline") + " --host " + executable("test_task_resources")
            check(f"resource model with {ceiling} host profile", command,
                  "PASS resource ownership", kernel=component)
        if args.case in resource_cases:
            prepare_resource_image(native=args.case=="kernel-baseline",
                                   attached=args.case in ("namespaces", "mount-namespace", "mount-flags"))
            resource_cases[args.case]()
            return
        if args.case == "pidfd-table":
            result["experiment"] = {"productionAdapter": False, "requiresThreadPidfd": True}
            check("same-group private-table pidfd", executable("pidfd_table") + " "
                  + root + "/pidfd", "PASS same-group private-table pidfd feasibility")
            return
        if args.case in ("all", "open-job"):
            check("deferred open ownership", executable("test_open_job"),
                  "PASS deferred open ownership")
            if args.case == "open-job":
                return
        if args.case == "ofd-order":
            check("active OFD ordering", executable("test_task_resources") + " --case ownership",
                  "PASS resource ownership", patterns=("PASS native and forced-conservative OFD controls",
                                                      "PASS conservative inode ordering"))
            return
        if args.case == "rpc":
            check("filesystem RPC ownership", executable("test_rpc") + " "
                  + root + "/model-rpc", "PASS filesystem service fixture")
            return
        if args.case == "fs-dispatch":
            result["experiment"] = {"productionAdapter": False, "productionFilesystemWorker": True,
                                    "sharedRequestBuffers": True, "execBootstrap": "ADDFD_SEND"}
            check("shared request buffer ownership", executable("test_interception_buffers"),
                  "PASS shared request buffer ownership")
            value = check("filesystem worker descriptor transport", executable("fs_dispatch") + " "
                          + root + "/dispatch", "PASS filesystem worker descriptor transport experiment")
            cases = [line for line in value["output"].splitlines()
                     if line.startswith("PASS filesystem worker O_PATH ")]
            result["experiment"]["cases"] = len(cases)
            result["experiment"]["execCases"] = sum(" exec=1 " in line for line in cases)
            result["experiment"]["sharedFilesCases"] = sum(" sharedFiles=1 " in line for line in cases)
            return
        if args.case == "fd-lifecycle":
            result["experiment"] = {"productionAdapter": False}
            value = check("native private-FD lifecycle", executable("fd_lifecycle") + " "
                          + root + "/lifecycle", "PASS native private-FD lifecycle experiment")
            result["experiment"]["limitations"] = [line.removeprefix("LIMIT ")
                for line in value["output"].splitlines() if line.startswith("LIMIT ")]
            return
        if args.case == "fd-messages":
            result["experiment"] = {"productionAdapter": False, "adoptionBlocked": True,
                                    "runtimeMessageOwner": True}
            value = check("message-bound descriptor origins", executable("fd_handoff") + " "
                          + root + "/messages --origin-messages", "PASS message-origin association experiment")
            result["experiment"]["limitations"] = [line.removeprefix("LIMIT ") for line in value["output"].splitlines()
                                                     if line.startswith("LIMIT ")]
            result["experiment"]["observations"] = [line for line in value["output"].splitlines() if line.startswith("OBS ")]
            result["experiment"]["unavailable"] = [line.removeprefix("UNAVAILABLE ") for line in value["output"].splitlines()
                                                    if line.startswith("UNAVAILABLE ")]
            result["experiment"]["unobserved"] = [line.removeprefix("UNOBSERVED ") for line in value["output"].splitlines()
                                                   if line.startswith("UNOBSERVED ")]
            return
        if args.case == "fd-parcel":
            result["experiment"] = {"productionAdapter": False, "adoptionBlocked": True}
            value = check("native kernel-parcel experiment", executable("fd_handoff") + " "
                          + root + "/parcel --kernel-parcel", "PASS native kernel-parcel experiment")
            result["experiment"].update({
                "limitations": [line.removeprefix("LIMIT ") for line in value["output"].splitlines()
                                if line.startswith("LIMIT ")],
                "unobserved": [line.removeprefix("UNOBSERVED ") for line in value["output"].splitlines()
                               if line.startswith("UNOBSERVED ")]})
            return
        if args.case in ("fd-range", "native-name-events", "directory-rights", "launch-cancel", "proc-custody", "exec-custody", "fd-custody", "fd-custody-dirfd", "fd-custody-nofollow", "fs-buffer", "fs-signals", "fs-results", "fs-export", "fs-return", "fs-directory", "fs-capture", "xattr"):
            prepare_resource_image(native=True, attached=True)
            if args.case == "fd-range":
                check_fd_ranges()
                return
            if args.case == "xattr":
                check_xattrs()
                return
            if args.case == "native-name-events":
                check_native_name_events()
                return
            if args.case == "directory-rights":
                check_directory_rights()
                return
            if args.case == "launch-cancel":
                check_cancellation()
                return
            if args.case == "proc-custody":
                check_proc_custody()
                return
            if args.case == "exec-custody":
                check_exec_custody()
                return
            if args.case == "fs-capture":
                check_captures()
                return
            if args.case == "fs-signals":
                check_mutation_signals()
                return
            if args.case == "fs-buffer":
                check_buffers()
                return
            if args.case == "fs-results":
                check_buffer_descriptors()
                return
            if args.case == "fs-export":
                check_exports()
                return
            if args.case == "fs-return":
                check_returns()
                return
            if args.case == "fs-directory":
                check_directories()
                return
            check_custody(args.case.removeprefix("fd-custody"))
            return
        if args.case == "mapping-task":
            check("native private mapping task", executable("mapping_task"),
                  "PASS private mapping task kernel feasibility")
            return
        if args.case in ("all", "cgroup"):
            check("resource ownership model", executable("test_task_resources")
                  + (" --case ownership" if args.case == "cgroup" else ""))
        if args.case == "cgroup":
            prepare_resource_image()
            check_cgroups()
            return
        if args.case in ("all", "fd-handoff"):
            check("native descriptor publication", executable("fd_handoff") + " " + root + "/handoff",
                  "PASS native FD publication boundaries")
        if args.case == "fd-handoff":
            return
        for name in (("inodes", "mounts", "credentials", "rpc", "snapshot") if args.case == "all" else ()):
            check("filesystem model " + name, executable("test_" + name) + " "
                  + root + "/model-" + name, absent_patterns=(r"assertion .* failed",))
        prepare_resource_image(root_test=True, native=True, attached=True)
        if args.case == "all":
            check_kernel_workflows()
            check_namespaces()
            check_descriptor_metadata()
            check_proc_fifo_names()
            check_memfd_views()
            check_mount_capacity()
            check_buffers()
            check_guest_modes(("mqueue", "PASS guest mqueue:"))
        if args.case != "roots":
            check("native kernel namespace capabilities", executable("resource_guest") + " probe " + root + "/native")
            check("native resource semantics", executable("resource_guest") + " native " + root + "/native",
                  "PASS process resources")
            runner = guest_run + " --store " + root + f"/store{deadline(60)} -- "
            check_fd_ranges()
            for protected in (False, True):
                check("initial cwd and proc origins" + (" protected" if protected else ""),
                              guest_run + " --diagnostics --cwd /tmp --store "
                              + root + f"/store{deadline(60)} -- /bin/test "
                              + ("origins-protected" if protected else "origins") + " /tmp",
                              "PASS initial cwd and proc aliases",
                              patterns=(r"PROBE image-cwd pid=\d+ known=1",),
                              absent_patterns=(r"PROBE path-capture pid=\d+ base=\d+",))
                check("RPC cwd without private capture" + (" protected" if protected else ""),
                      runner + "/bin/test " + ("rpc-cwd-protected" if protected else "rpc-cwd")
                      + " /tmp", "PASS RPC cwd without guest directory capture")
            check("guest unprivileged chroot", runner + "/bin/test unprivileged-root /tmp",
                  "PASS unprivileged chroot denied without changing cwd")
            check("guest resource semantics", guest_run + " --user 0:0 --store "
                  + root + f"/store{deadline(60)} -- /bin/test guest-managed /tmp", "PASS process resources")
            check("guest namespace capabilities", runner + "/bin/test probe /tmp")
        check("guest roots", guest_run + " --user 0:0 --store "
              + root + f"/store{deadline(60)} -- /bin/root-test run", "PASS guest roots")
        check("native root directory", "mkdir -m 700 " + root + "/attached")
        check("guest native roots", guest_run + " --user 0:0 --store "
              + root + "/store --bind " + root + f"/attached /jail{deadline(60)}"
              + " -- /bin/root-test attached", "PASS guest roots")
        if args.compare_installed:
            result["comparison"] = {}
            candidates = {name: guest_command(binary, root + '/store', *args.launch_deadline(60))
                          for name, binary in (('installed', 'shroot'), ('candidate', guest_run))}
            for workload in ("metadata", "spawn"):
                program = ['--', '/bin/test', workload, '/tmp']
                samples = {name: [] for name in candidates}
                counters = {}
                for turn in range(4):
                    order = list(candidates) if turn % 2 == 0 else list(reversed(candidates))
                    for name in order:
                        value = check(f"{workload} {name} round {turn}",
                                      shlex.join([*candidates[name], *program]), "PASS workload=" + workload)
                        elapsed = int(re.search(r"elapsedNs=(\d+)", value["output"])[1])
                        if turn:
                            samples[name].append(elapsed)
                for name, prefix in candidates.items():
                    value = check(f"{workload} {name} counters",
                                  shlex.join([*prefix, '--statistics', *program]), "PASS workload=" + workload)
                    counters[name] = [line for line in value["output"].splitlines() if line.startswith("MD_")]
                result["comparison"][workload] = {"elapsedNs": samples, "counters": counters,
                    "medianNs": {name: statistics.median(values) for name, values in samples.items()}}
                def operations(lines):
                    return [re.sub(r"\s+(?:\w*Ns|ns)=\d+", "", line) for line in lines
                            if not line.startswith(("MD_CPU ", "MD_BROKER synchronousWake="))]
                result["comparison"][workload]["sameOperationCounts"] = (
                    operations(counters["installed"]) == operations(counters["candidate"]))
    finally:
        try:
            if not args.keep:
                check("remove owned fixtures", "rm -rf " + root)
        finally:
            try:
                executor.close()
            finally:
                result['executor'] = executor.evidence
                name = "resource-results.json" if args.case == "all" else "resource-" + args.case + "-results.json"
                (args.build / name).write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
