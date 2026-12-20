#!/usr/bin/env python3
"""Exercise the production guest runtime with real browser workloads."""
import argparse
import json
from pathlib import Path
import shlex
import sys
import uuid

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from fixture_executor import FixtureExecutor, bounded_command, guest_command, guest_tool
from test_oci_services import add_machine_entry_argument, machine_entry_failure, record_machine_entry


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--build", type=Path, required=True)
    parser.add_argument("--store", required=True, help="Prepared disposable guest store")
    parser.add_argument("--installed", action="store_true", help="Use the installed APK's immutable guest bundle")
    FixtureExecutor.add_argument(parser)
    add_machine_entry_argument(parser)
    parser.add_argument("--deadline-seconds", type=int, default=120,
                        help="Owned process-tree event deadline, 5 to 120 seconds")
    parser.add_argument("--scope", choices=("application", "renderer-seccomp-only", "zygote-ipc-only"), default="application",
                        help="Label a partial layer-two experiment separately from full browser startup")
    parser.add_argument("--quiet", action="store_true", help="Retain the workload log without echoing it to the console")
    parser.add_argument("--admit-elf", help="Explicit sealed-ELF logical credential admission")
    parser.add_argument("--user", help="Explicit guest identity, independent of image admission")
    parser.add_argument("--expect-artifact", help="Fresh guest PNG path; require its signature after exit")
    parser.add_argument("--expect-output", help="Require this literal in the output, e.g. a rendered DOM marker")
    parser.add_argument('--work-dir', help='Create a fresh guest directory under /tmp; remove it after observation')
    parser.add_argument("program", nargs=argparse.REMAINDER)
    args = parser.parse_args()
    args.build.mkdir(parents=True, exist_ok=True)
    if not 5 <= args.deadline_seconds <= 120:
        parser.error("deadline must be between 5 and 120 seconds")
    if args.program[:1] == ["--"]:
        args.program.pop(0)
    if not args.program:
        parser.error("missing guest program")
    if args.work_dir is not None and (Path(args.work_dir).parent != Path('/tmp')
            or args.work_dir != str(Path(args.work_dir)) or Path(args.work_dir).name == '..'):
        parser.error('--work-dir must name a direct child of /tmp')
    if args.executor == 'local' and args.installed:
        parser.error('--installed requires an external shell/app test adapter')
    tag = uuid.uuid4().hex
    executor = FixtureExecutor.connect(args.build, args.executor, 'browser')
    remote = executor.root
    report = {"id": tag, "directory": remote, **executor.state,
              "uid": executor.uid, "adapter": "selective-TRACE-USER_NOTIF", "productionAdapter": True,
              "scope": args.scope, "layerOneEstablished": False,
              "procRootDomain": True,
              "admittedElf": args.admit_elf,
              "guestUser": args.user, "guestDirectory": args.work_dir,
              "entryMode": 'default' if args.machine_entry is None else 'lazy' if args.machine_entry else 'base',
              "sandboxSupportEstablished": False, "consoleClosed": False,
              "workloadCompleted": False, "commands": [], "uploads": []}
    def command(value, check=True):
        # A lost remote receipt does not establish that the command stopped.
        if executor.mode != 'local':
            report["unconfirmedCommand"] = value
        result = executor.execute(value, args.deadline_seconds + 20)
        report.pop("unconfirmedCommand", None)
        report["commands"].append({"command": value, **result})
        if check:
            assert result["exitCode"] == 0, result
        return result

    owned_directory = None
    try:
        report["identity"] = command("id")["output"]
        report["kernel"] = command("uname -a")["output"]
        if not args.installed:
            helpers = []
            for name in ("libshroot_guest_supervisor.so", "libshroot_guest_run.so",
                         "libshroot_guest_bootstrap.so", "libshroot_guest_service.so"):
                helpers.append(remote + "/" + name)
                report["uploads"].append(executor.upload(args.build / name, helpers[-1]))
            if args.executor != 'app':
                command(shlex.join(['chmod', '700', *helpers]))
            report["hashes"] = command(shlex.join(['sha256sum', *helpers]))["output"]
        report["installed"] = args.installed
        runner = ((executor.libraries + '/libshroot_guest_run.so' if args.executor == 'app' else 'shroot')
                  if args.installed else executor.native_path(remote + "/libshroot_guest_run.so"))
        prefix = guest_command(runner, args.store, *(['--user', args.user] if args.user else []))
        if args.work_dir:
            command(shlex.join(guest_tool(prefix, 'mkdir', '-m', '700', '--', args.work_dir)))
            owned_directory = args.work_dir
        if args.expect_artifact:
            command(shlex.join([*prefix, "--", "/bin/sh", "-ec", '[ ! -e "$1" ] && [ ! -L "$1" ]',
                                "fresh-artifact", args.expect_artifact]))
        # EVENT_WAIT: owned tracee events; outer deadline bounds cancellation.
        # Neither deadline is a startup settling delay or evidence of readiness.
        argv = [*prefix, "--diagnostics", "--deadline-seconds", str(args.deadline_seconds)]
        if args.machine_entry is not None:
            argv += ['--env', 'SHROOT_MACHINE_ENTRY=' + str(int(args.machine_entry))]
            if args.machine_entry:
                argv.append('--statistics')
        if args.admit_elf:
            argv += ['--admit-elf', args.admit_elf]
        launch = bounded_command(executor, [*argv, '--', *args.program], args.deadline_seconds + 10, kill_after=5)
        log = remote + "/browser.log"
        result = command(launch + " >" + shlex.quote(log) + " 2>&1", check=False)
        local_log = args.build / ("browser-" + tag + ".log")
        executor.download(log, local_log)
        output = local_log.read_text(errors="replace")
        report["log"] = str(local_log)
        report["exitCode"] = result["exitCode"]
        if not args.quiet:
            print(output, end="", flush=True)
        checks = []
        if args.expect_output:
            checks.append(args.expect_output in output)
            report["expectedOutput"] = {"text": args.expect_output, "found": checks[-1]}
        if args.expect_artifact:
            staged = remote + '/screenshot.png'
            copy = command(shlex.join(guest_tool(prefix, 'cat', '--', args.expect_artifact))
                           + ' >' + shlex.quote(staged), check=False)
            artifact = report["artifact"] = {"path": args.expect_artifact, "pngSignature": False}
            if copy['exitCode'] == 0:
                target = args.build / ('browser-' + tag + '.png')
                executor.download(staged, target)
                with target.open('rb') as image:
                    artifact['pngSignature'] = image.read(8) == b'\x89PNG\r\n\x1a\n'
                if artifact['pngSignature']:
                    artifact['local'] = str(target)
                else:
                    target.unlink()
            checks.append(artifact['pngSignature'])
        if args.machine_entry:
            evidence = report['machineEntry'] = {'processes': [], 'completed': 0}
            record_machine_entry(evidence, output)
            failure = machine_entry_failure(evidence)
            if failure:
                report['coverageFailure'] = failure
                print(failure, file=sys.stderr)
        verified = all(checks) and 'coverageFailure' not in report
        report["workloadCompleted"] = result["exitCode"] == 0 and bool(checks) and verified
        return result["exitCode"] or int(not verified)
    finally:
        try:
            if 'unconfirmedCommand' not in report:
                if owned_directory is not None:
                    command(shlex.join(guest_tool(prefix, 'rm', '-rf', '--', owned_directory)))
                    report['guestDirectoryRemoved'] = True
                if executor.mode != 'local':
                    command(shlex.join(['rm', '-rf', '--', remote]))
                    report['workspaceRemoved'] = True
        except Exception as error:
            report['cleanupFailure'] = repr(error)
            raise
        finally:
            if executor.mode != 'local' and not report.get('workspaceRemoved'):
                report['workspaceRetained'] = remote
            try:
                executor.close()
            except Exception as error:
                report['closeFailure'] = repr(error)
                raise
            finally:
                report["consoleClosed"] = executor.closed
                report['executor'] = executor.evidence
                path = args.build / ("browser-results-" + tag + ".json")
                path.write_text(json.dumps(report, indent=2) + "\n")
                print("Report:", path, flush=True)


if __name__ == "__main__":
    sys.exit(main())
