#!/usr/bin/env python3
"""Native named stores: durable identity, dependencies and process ownership."""
import argparse
from contextlib import closing
import fcntl
import json
import os
from pathlib import Path
import selectors
import shutil
import sqlite3
import subprocess
import tarfile
import tempfile
import unittest
import uuid

from client_fixture import archive_fixture, installed_resolver
from fixture_executor import FixtureWatchdog, add_external_watchdog
from rootfs_oci_fixture import write_layout

BUILD = None


class CliHelpTest(unittest.TestCase):
    def test_probe_uses_selected_runtime_and_preserves_its_status(self):
        with tempfile.TemporaryDirectory(prefix="shroot-probe-") as directory:
            helper = Path(directory) / "libshroot_guest_supervisor.so"
            helper.symlink_to((BUILD / "client-fixture/libshroot_guest_image.so").resolve(strict=True))
            cli = [BUILD / "shroot", "--runtime", directory, "--probe"]
            missing = subprocess.run(cli, capture_output=True, text=True)
            self.assertEqual(125, missing.returncode, missing)
            bootstrap = Path(directory) / "libshroot_guest_bootstrap.so"
            bootstrap.symlink_to(helper)
            # A host runtime can probe without the image worker.
            local = shutil.copy(BUILD / "shroot", directory)
            for command in (cli, [local, "--probe"]):
                run = subprocess.run(command, capture_output=True, text=True)
                self.assertEqual(42, run.returncode, run.stderr)
                self.assertEqual([str(bootstrap), "--probe"], run.stdout.splitlines())

    def test_launch_help_without_runtime_or_library(self):
        with tempfile.TemporaryDirectory(prefix="shroot-help-") as directory:
            missing = Path(directory) / "missing"
            cli = [BUILD / "shroot", "--library", missing, "--runtime", missing]
            self.assertEqual(subprocess.check_output([BUILD / "shroot", "--version"]),
                             subprocess.check_output([*cli, "--version"]))
            def help_text(*args):
                return subprocess.run([*cli, *args, "--help"], check=True,
                                      capture_output=True, text=True).stdout
            full = help_text()
            for command in ("run", "exec", "login"):
                with self.subTest(command=command):
                    launch = help_text(command)
                    self.assertIn(launch, full)
                    self.assertIn("--socket-host-path GUEST_PATH HOST_PATH", launch)
                    for flag, guest in (("--socket-path", "GUEST_PATH"),
                                        ("--socket-abstract", "GUEST_NAME"),
                                        ("--socket-resource-path", "GUEST_PATH"),
                                        ("--socket-resource-abstract", "GUEST_NAME")):
                        self.assertIn(f"{flag} {guest} HOST_NAME", launch)
            self.assertFalse(missing.exists())


class LibraryTest(FixtureWatchdog, unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="shroot-library-")
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.library = self.root / "library"
        self.cli = [str(BUILD / "shroot"), "--runtime", str(BUILD)]
        self.archive = self.root / "rootfs.tar.gz"
        archive_fixture(BUILD, self.archive)
        self.call("init")

    def command(self, *args, code=0, env=None, cwd=None, error=None):
        result = subprocess.run(self.cli + [str(arg) for arg in args], text=True,
                                capture_output=True, timeout=self.wall_timeout(30), env=env, cwd=cwd)
        self.assertEqual(result.returncode, code, result.stdout + result.stderr)
        if error is not None:
            self.assertIn(str(error), result.stderr)
        return result.stdout

    def call(self, *args, code=0):
        return self.command("--library", self.library, *args, code=code)

    def install(self, name):
        self.call("install", self.archive, "--rootfs", "--name", name)
        return json.loads(self.call("resolve", name))

    def test_install_proot_backup_has_its_own_image_identity(self):
        tree = self.root / "example/rootfs"
        tree.mkdir(parents=True)
        (tree / "file").write_bytes(b"guest data")
        backup = self.root / "backup.tar.gz"
        with tarfile.open(backup, "w:gz") as tar:
            tar.add(tree.parent, arcname="example")
        def image(option, name):
            self.call("install", backup, option, "--name", name)
            return json.loads(self.call("resolve", name))["image"]
        plain = image("--rootfs", "literal")
        migrated = image("--proot-distro", "migrated")
        self.assertNotEqual(plain, migrated)
        self.assertEqual(migrated, image("--proot-distro", "second"))
        self.call("install", self.archive, "--proot-distro", "--name", "not-a-backup", code=1)
        self.assertNotIn("not-a-backup", [env["name"] for env in json.loads(self.call("list"))])

    def test_cli_selects_default_without_touching_storage(self):
        home = self.root / "home with spaces"
        home.mkdir()
        env = dict(os.environ, SHROOT_LIBRARY="", HOME=str(home), XDG_DATA_HOME="relative", PREFIX="/outer/termux")
        expected = home / ".local/share/shroot"
        # A packager-selected path is fixed. Never run a mutator on that location.
        cache = BUILD / "CMakeCache.txt"
        configured = next((line.partition("=")[2] for line in cache.read_text().splitlines()
                           if line.startswith("SHROOT_DEFAULT_LIBRARY:")), "") if cache.exists() else ""
        if configured:
            self.assertEqual(self.command("--print-library", env=env).strip(), configured)
            return
        self.assertEqual(self.command("--print-library", env=env).strip(), str(expected))
        self.assertEqual(json.loads(self.command("list", env=env)), [])
        self.assertFalse((home / ".local").exists())
        env["XDG_DATA_HOME"] = str(self.root / "data")
        expected = self.root / "data/shroot"
        self.assertEqual(self.command("--print-library", env=env).strip(), str(expected))
        self.command("--library", expected, "list", env=env, code=1, error=expected)
        self.assertFalse(expected.parent.exists())
        (self.root / "work").mkdir()
        def default(*args, **kwargs):
            return self.command(*args, env=env, cwd=self.root, **kwargs)
        default("install", self.archive, "--rootfs", "--name", "work")
        default("exec", "work", "--", "/bin/client-guest", "exit42", code=42)
        self.assertEqual(json.loads(default("--library", self.library, "list")), [])
        self.assertEqual(json.loads(default("list"))[0]["name"], "work")
        default("backup", "work", "copy.tar.zst")
        default("remove", "work")
        self.assertTrue((self.root / "work").is_dir())
        default("restore", "copy.tar.zst", "--name", "work")
        store = Path(json.loads(default("resolve", "work"))["store"])
        default("exec", os.path.relpath(store, self.root.resolve()), "--", "/bin/client-guest", "exit42", code=42)

    def test_host_default_and_explicit_library_have_distinct_precedence(self):
        host = dict(os.environ, SHROOT_LIBRARY=str(self.root / "host library"))
        self.assertEqual(self.command("--print-library", env=host).strip(), host["SHROOT_LIBRARY"])
        self.assertEqual(json.loads(self.command("list", env=host)), [])
        self.assertFalse(Path(host["SHROOT_LIBRARY"]).exists())
        item = self.install("selected")
        self.assertEqual(self.command("--library", self.library, "path", "selected", env=host).strip(), item["store"])
        self.command("--print-library", env=dict(host, SHROOT_LIBRARY="relative"), code=125)

    def test_cli_invalid_locations_never_fall_back(self):
        env = dict(os.environ, HOME="", XDG_DATA_HOME="")
        self.assertEqual(json.loads(self.command("--library", self.library, "list", env=env)), [])
        for bad in (self.archive, self.archive / "subdir", self.root / "dangling", self.root / "partial"):
            if bad.name == "dangling":
                bad.symlink_to(self.root / "absent")
            if bad.name == "partial":
                bad.mkdir()
            self.command("--library", bad, "list", env=env, code=1, error=bad)

    def synthetic(self, name, sources=(), version=2):
        identity, key = str(uuid.uuid4()), str(uuid.uuid4())
        if version == 1:
            key = identity
        store = self.library / "instances" / key
        store.mkdir()
        with closing(sqlite3.connect(store / "namespace.db")) as db, db:
            db.execute("CREATE TABLE sources(path TEXT)")
            db.executemany("INSERT INTO sources VALUES(?)", [(str(source),) for source in sources])
        record = dict(format=version, name=name, id=identity, store=key, image="", source="fixture")
        if version == 1:
            del record["store"]
        path = self.library / "names" / (name + ".json")
        path.write_text(json.dumps(record))
        return store, path

    def test_install_shares_image_not_identity_and_retains_old_record(self):
        first, second = self.install("first"), self.install("second")
        self.assertEqual(first["image"], second["image"])
        self.assertNotEqual(first["store"], second["store"])
        self.assertNotEqual(first["id"], Path(first["store"]).name)
        self.assertEqual(len(list((self.library / "images").iterdir())), 1)
        saved = (self.library / "names/first.json").read_bytes()
        self.call("prune")
        self.assertEqual((self.library / "names/first.json").read_bytes(), saved)
        self.assertEqual([item["name"] for item in json.loads(self.call("list"))], ["first", "second"])
        self.call("remove", "first")
        replacement = self.install("first")
        self.assertNotEqual(first["id"], replacement["id"])
        self.assertEqual(second, json.loads(self.call("resolve", "second")))
        self.call("remove", "first")
        self.call("remove", "second")
        self.call("prune")
        self.assertFalse(list((self.library / "images").iterdir()))

    def test_guest_launch_backup_restore_and_resolver(self):
        first = self.install("first")
        subprocess.run([*self.cli, "--library", self.library, "login", "first", "--user", "alice",
                        "--", "/bin/client-guest", "umask=0027"],
                       umask=0o027, check=True, timeout=self.wall_timeout(30))
        self.call("exec", "first", "--env", "LIBSHROOT_TEST=retained ' value", "--",
                  "/bin/client-guest", "spaces ' ; $(false)")
        self.call("exec", "first", "--", "/bin/client-guest", "exit42", code=42)
        self.call("exec", "first", "/bin/client-guest", "exit42", code=42)
        self.call("resolver", "first", "nameserver 192.0.2.1\n", "--replace")
        backup = self.root / "backup.tar.zst"
        self.call("backup", "first", backup)
        self.call("restore", backup, "--name", "restored")
        restored = json.loads(self.call("resolve", "restored"))
        self.assertEqual(restored["image"], "")
        self.assertNotEqual(first["id"], restored["id"])
        self.call("exec", "restored", "--", "/bin/client-guest", "exit42", code=42)
        self.call("install", backup, "--oci", "--name", "imported")
        self.call("exec", "imported", "--", "/bin/client-guest", "exit42", code=42)

    def test_install_resolver_policy_is_per_instance(self):
        selected = "search guest.example\nnameserver 2001:db8::53\n"
        original = "nameserver 192.0.2.53\n"
        for name, args, expected in (("replace", ["--replace-resolver", selected], selected),
                                     ("seed", ["--resolver", selected], original),
                                     ("preserve", [], original)):
            with self.subTest(name=name):
                self.call("install", self.archive, "--rootfs", "--name", name, *args)
                store = json.loads(self.call("resolve", name))["store"]
                self.assertEqual(installed_resolver(BUILD, store, self.root / name, timeout=self.wall_timeout(30)), expected)
        self.assertEqual(len(list((self.library / "images").iterdir())), 1)

    def test_install_rejects_conflicting_resolver_options(self):
        for flags in (("--resolver", "--replace-resolver"), ("--replace-resolver", "--resolver"),
                      ("--replace-resolver", "--replace-resolver")):
            with self.subTest(flags=flags):
                self.call("install", self.archive, "--rootfs", "--name", "conflict",
                          flags[0], "nameserver 192.0.2.1", flags[1], "nameserver 192.0.2.2", code=125)
        self.assertEqual(json.loads(self.call("list")), [])

    def test_local_oci_reuses_shared_layers(self):
        layout = self.root / "layout"
        write_layout([self.archive], layout)
        resolver = "nameserver 2001:db8::1\n"
        self.call("install", layout, "--oci", "--name", "a", "--replace-resolver", resolver)
        self.call("install", layout, "--oci", "--name", "b")
        store = json.loads(self.call("resolve", "a"))["store"]
        self.assertEqual(installed_resolver(BUILD, store, self.root / "etc-a", timeout=self.wall_timeout(30)), resolver)
        self.assertEqual(len(list((self.library / "layers").iterdir())), 1)
        self.call("remove", "a")
        self.call("prune")
        self.call("exec", "b", "--", "/bin/client-guest", "exit42", code=42)
        self.call("remove", "b")
        self.call("prune")
        self.assertFalse(list((self.library / "layers").iterdir()))

    def test_catalog_lock_allows_readers_and_blocks_mutations(self):
        self.synthetic("a")
        with (self.library / "library.lock").open("r+") as lock:
            fcntl.lockf(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            self.call("remove", "a", code=1)
            self.call("prune", code=1)
            self.assertEqual(len(json.loads(self.call("list"))), 1)
            self.call("resolve", "a")

    def test_local_oci_rejects_fifo_inputs_without_waiting(self):
        for name in ("index.json", "blob"):
            with self.subTest(input=name):
                layout = self.root / ("fifo-" + name)
                descriptor = write_layout([self.archive], layout)
                source = layout / "index.json" if name == "index.json" else layout / "blobs/sha256" / descriptor["digest"][7:]
                source.unlink()
                os.mkfifo(source)
                self.call("install", layout, "--oci", "--name", "fifo", code=1)
        self.assertFalse(list((self.library / "names").iterdir()))

    def test_relocation_preserves_identity_and_relative_sources(self):
        before = self.install("a")
        destination = self.root / "moved"
        with (self.library / "library.lock").open("r+") as lock:
            fcntl.lockf(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            self.command("relocate-library", self.library, destination, code=1)
        self.command("relocate-library", self.library, destination)
        self.assertFalse(self.library.exists())
        self.library = destination
        after = json.loads(self.call("resolve", "a"))
        self.assertEqual(after["id"], before["id"])
        self.assertEqual(Path(after["store"]).name, Path(before["store"]).name)
        self.call("exec", "a", "--", "/bin/client-guest", "exit42", code=42)
        self.call("prune")

    def test_independent_store_key_and_missing_store(self):
        original, record = self.synthetic("original")
        selected, other = self.synthetic("selected")
        data = json.loads(record.read_text())
        identity = data["id"]
        data["store"] = selected.name
        record.write_text(json.dumps(data))
        other.unlink()
        self.call("prune")
        self.assertFalse(original.exists())
        self.assertEqual(json.loads(self.call("resolve", "original"))["id"], identity)
        self.command("remove", selected)
        self.call("resolve", "original", code=1)
        self.assertEqual(len(json.loads(self.call("list"))), 1)
        self.call("remove", "original")
        self.assertEqual(json.loads(self.call("list")), [])

    def test_removal_and_input_journals_are_owned_and_recovered(self):
        store, record = self.synthetic("interrupted")
        tomb = store.with_name(".md-remove-" + store.name)
        store.rename(tomb)
        self.call("remove", "interrupted")
        self.assertFalse(record.exists() or tomb.exists())
        (self.library / "names/.publish-abandoned").write_text("unpublished")
        work = self.library / "work/install-abandoned"
        work.mkdir()
        (work / "input").write_bytes(b"input")
        cache = self.library / "cache" / ("a" * 64)
        cache.write_bytes(b"verified-on-demand")
        self.call("prune")
        self.assertFalse(work.exists() or cache.exists())
        self.assertFalse(list((self.library / "names").iterdir()))

    def test_long_chain_and_self_projection_dependencies(self):
        previous = None
        stores = []
        for index in range(200):
            store, record = self.synthetic("node" + str(index), [previous / "objects"] if previous else [])
            with closing(sqlite3.connect(store / "namespace.db")) as db, db:
                db.execute("INSERT INTO sources VALUES(?)", (str(store / "objects"),))
            stores.append(store)
            record.unlink()
            previous = store
        self.call("prune")
        self.assertFalse(any(store.exists() for store in stores))

    def test_old_metadata_is_read_without_schema_admission_or_rewrite(self):
        store, record = self.synthetic("old", version=1)
        original = record.read_bytes()
        (store / "namespace.db").write_bytes(b"unsupported database")
        result = json.loads(self.call("resolve", "old"))
        self.assertEqual(result["id"], store.name)
        self.assertEqual(record.read_bytes(), original)
        self.call("remove", "old")
        self.assertFalse(store.exists())

    def test_alias_and_dependent_protect_selected_store(self):
        base, base_record = self.synthetic("base")
        middle, middle_record = self.synthetic("middle", ["../" + base.name + "/objects"])
        # A recorded absolute path can name the same store through a parent
        # alias, even when its objects directory is no longer present.
        alias_root = self.root / "instances-alias"
        alias_root.symlink_to(self.library / "instances", target_is_directory=True)
        layer = self.library / "layers" / ("layer-v1-" + "a" * 64)
        layer.mkdir()
        work, work_record = self.synthetic("work", [
            alias_root / middle.name / "objects",
            alias_root / ".." / "layers" / layer.name / "objects",
        ])
        self.call("remove", "base", code=1)
        self.call("remove", "middle", code=1)
        base_record.unlink()
        middle_record.unlink()
        self.call("prune")
        self.assertTrue(base.exists() and middle.exists() and layer.exists())
        alias = self.library / "names/alias.json"
        data = json.loads(work_record.read_text())
        data["name"] = "alias"
        alias.write_text(json.dumps(data))
        self.call("remove", "work", code=1)
        alias.unlink()
        work_record.unlink()
        lock = os.open(work, os.O_RDONLY)
        try:
            fcntl.flock(lock, fcntl.LOCK_SH)
            self.call("prune", code=1)
            self.assertTrue(base.exists() and middle.exists() and work.exists())
        finally:
            os.close(lock)
        self.call("prune")
        self.assertFalse(base.exists() or middle.exists() or work.exists() or layer.exists())

    def test_directory_suffix_keeps_source_owner(self):
        source, record = self.synthetic("source")
        objects = source / "objects"
        objects.mkdir()
        alias = self.root / "body"
        alias.symlink_to(objects, target_is_directory=True)
        _, dependent = self.synthetic("work", [str(alias) + "/."])
        self.call("remove", "source", code=1)
        record.unlink()
        self.call("prune")
        self.assertTrue(alias.samefile(objects))
        dependent.unlink()
        self.call("prune")
        self.assertFalse(source.exists())
        self.assertTrue(alias.is_symlink())

    def test_cycles_and_unknown_store_fail_before_removal(self):
        a, ar = self.synthetic("a")
        alias = self.root / "alias-to-a"
        alias.symlink_to(a, target_is_directory=True)
        b, br = self.synthetic("b", [alias / "objects"])
        ar.unlink()
        br.unlink()
        for parent in (b, b / "gone" / ".."):
            with closing(sqlite3.connect(a / "namespace.db")) as db, db:
                db.execute("DELETE FROM sources")
                db.execute("INSERT INTO sources VALUES(?)", (str(parent / "objects"),))
            self.call("prune", code=1)
            self.assertTrue(a.exists() and b.exists())
        (a / "namespace.db").write_bytes(b"not SQLite")
        self.call("prune", code=1)
        self.assertTrue(a.exists() and b.exists())

    def test_record_validation_never_selects_external_storage(self):
        store, record = self.synthetic("a")
        data = json.loads(record.read_text())
        for key, value in (("store", "../outside"), ("id", "1-1-1-1-1"), ("image", "a/b"),
                           ("name", "other"), ("format", 4294967298), ("format", 3)):
            record.write_text(json.dumps(dict(data, **{key: value})))
            self.call("resolve", "a", code=1)
            self.call("remove", "a", code=1)
        record.write_text(json.dumps(data)[:-1] + ',"name":"a"}')
        self.call("list", code=1)
        self.assertTrue(store.exists())
        record.unlink()
        record.symlink_to(self.archive)
        self.call("list", code=1)

    def test_live_guest_store_and_catalog_cancellation(self):
        self.install("held")
        command = self.cli + ["--library", str(self.library), "exec", "held", "--", "/bin/client-guest", "hold"]
        process = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        try:
            with selectors.DefaultSelector() as selector:
                selector.register(process.stdout, selectors.EVENT_READ)
                self.assertTrue(selector.select(self.wall_timeout(10)), "guest readiness")
                self.assertEqual(os.read(process.stdout.fileno(), 6), b"ready\n")
            record, = json.loads(self.call("list"))
            self.assertNotIn("activeLaunches", record)
            self.assertEqual(json.loads(self.call("list", "--launches")), [dict(record, activeLaunches=1)])
            self.call("remove", "held", code=1)
            process.terminate()
            output, error = process.communicate(timeout=self.wall_timeout(10))
            self.assertIn(process.returncode, (143, 0), (output, error))
            self.assertEqual(json.loads(self.call("list", "--launches")), [dict(record, activeLaunches=0)])
            self.call("remove", "held")
            self.call("prune")
        finally:
            if process.poll() is None:
                process.terminate()
                process.communicate(timeout=self.wall_timeout(10))

    def test_nonregular_input_and_interrupted_install_cleanup(self):
        fifo = self.root / "fifo"
        os.mkfifo(fifo)
        self.call("install", fifo, "--rootfs", "--name", "blocked", code=1)
        link = self.root / "link"
        link.symlink_to(self.archive)
        self.call("install", link, "--rootfs", "--name", "blocked", code=1)
        for option in ("--resolver", "--replace-resolver"):
            self.call("install", self.archive, "--rootfs", "--name", "blocked", option, "x" * 8193, code=1)
        self.assertEqual(json.loads(self.call("list")), [])
        self.call("prune")
        self.assertFalse(list((self.library / "instances").iterdir()))
        self.assertFalse(list((self.library / "images").iterdir()))


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    add_external_watchdog(parser)
    parser.add_argument("build", type=Path)
    args, remaining = parser.parse_known_args()
    LibraryTest.external_watchdog = args.external_watchdog
    BUILD = args.build.resolve()
    unittest.main(argv=[__file__, *remaining])
