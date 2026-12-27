"""Read declarative os-release metadata without starting a guest."""
import argparse
from functools import partial
import io
import json
from pathlib import Path
import subprocess
import tarfile
import tempfile
from fixture_executor import FixtureWatchdog

def inspect(cli, files, check_transport=False, *, timeout=30):
    def query(*args):
        return subprocess.check_output([cli, *args], timeout=timeout)

    with tempfile.TemporaryDirectory(prefix="shroot-logo-") as tmp:
        archive, store = Path(tmp) / "root.tar", Path(tmp) / "image"
        with tarfile.open(archive, "w") as tar:
            for name, data in files.items():
                entry = tarfile.TarInfo(name)
                if isinstance(data, str):
                    entry.type, entry.linkname = tarfile.SYMTYPE, data
                    tar.addfile(entry)
                else:
                    entry.size = len(data)
                    tar.addfile(entry, io.BytesIO(data))
        query("rootfs", archive, store)
        if check_transport:
            reply = query("files", store, "read", "512", "/missing", "/usr/lib/os-release", "--next", "/missing")
            assert reply.decode().splitlines() == ["1:" + files["usr/lib/os-release"].hex(), "-"]
            roots = query("application-roots", store).decode().splitlines()
            assert "/usr/share" in [bytes.fromhex(path).decode() for path in roots]
        return json.loads(query("os-info", store))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("build", type=Path)
    args = FixtureWatchdog.parse(parser)
    read = partial(inspect, args.build.resolve() / "shroot", timeout=args.wall_timeout(30))

    vendor = b'PRETTY_NAME="Vendor OS"\nVERSION_ID=42\nLOGO=vendor-logo\n'
    assets = {"usr/lib/os-release": vendor}
    expected = {"prettyName": "Vendor OS", "versionId": "42", "logo": "vendor-logo"}
    assert read(assets, check_transport=True) == expected
    assert read({**assets, "etc/os-release": "../usr/lib/os-release"}) == expected
    override = b'PRETTY_NAME="Work \\"OS\\""\nLOGO=/usr/share/icons/hicolor/48x48/places/vendor-logo.png\n'
    assert read({**assets, "etc/os-release": override}) == {
        "prettyName": 'Work "OS"', "versionId": "", "logo": "/usr/share/icons/hicolor/48x48/places/vendor-logo.png"}
    assert read({"etc/os-release": b"PRETTY_NAME='$(not-executed)'\nLOGO=unknown\n"})["prettyName"] == "$(not-executed)"
    assert read({"etc/os-release": b"x"*17000, **assets}) == {"prettyName": "", "versionId": "", "logo": ""}
    print("PASS offline OS presentation: precedence, symlink, quoting, logo, missing and oversized data")
