#!/usr/bin/env python3
"""Install and run ABI fixtures in an explicitly selected disposable guest store."""
import argparse
from pathlib import Path
import tarfile
import tempfile
import uuid
from fixture_executor import FILTER_OBSERVER, FixtureExecutor, filter_observer_prefix
from test_oci_services import Suite, add_machine_entry_argument


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("build", type=Path)
    parser.add_argument("--libc-build", type=Path, required=True)
    parser.add_argument("--static-build", type=Path, required=True)
    parser.add_argument("--libc", choices=["glibc", "musl"], required=True)
    parser.add_argument("--store", required=True)
    parser.add_argument("--user", default="2000:2000", help="Logical guest account for ABI execution")
    FixtureExecutor.add_argument(parser)
    add_machine_entry_argument(parser)
    args = parser.parse_args()
    try:
        fixture_uid, fixture_gid = map(int, args.user.split(":"))
    except ValueError:
        parser.error("--user requires numeric UID:GID")
    if not all(0 <= value < 2**32 - 1 for value in (fixture_uid, fixture_gid)):
        parser.error("--user IDs must fit Linux uid_t and gid_t")
    args.user = f"{fixture_uid}:{fixture_gid}"
    tag = uuid.uuid4().hex
    files = [args.libc_build / ("md-" + name + "-fixture") for name in ["exec", "execfd", "process_image", "arguments", "ipc"]]
    static = {args.static_build / f"md-static-{kind}{suffix}": [args.user, kind, str(alignment)]
              for kind in ("exec", "pie") for suffix, alignment in (("", 65536), ("-2m", 2097152))}
    files += [*static, args.static_build / "md-freestanding-fixture"]
    def fixture_metadata(info):
        info.uid, info.gid = fixture_uid, fixture_gid
        info.uname = info.gname = ""
        info.mode = 0o755 if info.name.startswith("usr/bin/") else 0o644
        return info

    suite = Suite(args.build, args.build, executor=args.executor, machine_entry=args.machine_entry)
    result, command = suite.report, suite.command
    result.update(libc=args.libc, store=args.store, user=args.user, checks=[])
    mount = '/md-abi-' + tag
    root = suite.guest(args.store, '--user', '0:0')
    try:
        observer = suite.base + '/' + FILTER_OBSERVER
        result['filterObserver'] = suite.stage_binary(args.build / FILTER_OBSERVER, observer)
        with tempfile.TemporaryDirectory() as staging:
            archive = Path(staging) / "fixtures.tar"
            with tarfile.open(archive, "w", dereference=True) as output:
                for path in files:
                    output.add(path, arcname="usr/bin/" + path.name, recursive=False, filter=fixture_metadata)
                output.add(Path(__file__).with_name("fixtures") / "md-guest-fixture",
                           arcname="etc/md-guest-fixture", recursive=False, filter=fixture_metadata)
            result['bundle'] = suite.stage_file(archive, suite.base + '/fixtures.tar')
        with suite.guest_directories(root, mount):
            command(root + ['--bind-ro', suite.base, mount, '--', '/bin/tar', '-xf', mount + '/fixtures.tar', '-C', '/'])
            for path in files:
                # EVENT_WAIT: console command completion; timeout terminates a hung fixture tree.
                arguments = ["/usr/bin/" + path.name, *static.get(path, ())]
                if path.name == "md-ipc-fixture": arguments += ["local", "/tmp/md-ipc-" + tag]
                launch = suite.guest(args.store, '--user', args.user,
                                     '--deadline-seconds', '60', '--', *arguments)
                observe = path.name == "md-exec-fixture"
                if observe:
                    launch = filter_observer_prefix(suite.executor) + launch
                value = command(launch, timeout=75)
                if observe:
                    assert 'PASS 64 execs:' in value, value
                result["checks"].append({"fixture": path.name, "output": value})
                print(args.libc, path.name, value.strip(), flush=True)
        result["passed"] = True
    except Exception as error:
        result["failure"] = str(error)
        raise
    finally:
        suite.finish_scratch()


if __name__ == "__main__":
    main()
