"""Read declarative os-release metadata without starting a guest."""
import io
import json
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile

def inspect(cli, files, check_transport=False):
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
        subprocess.run([cli, "rootfs", archive, store], check=True, stdout=subprocess.DEVNULL)
        if check_transport:
            reply = subprocess.check_output([cli, "files", store, "read", "512", "/missing",
                                             "/usr/lib/os-release", "--next", "/missing"])
            assert reply.decode().splitlines() == ["1:" + files["usr/lib/os-release"].hex(), "-"]
            roots = subprocess.check_output([cli, "application-roots", store]).decode().splitlines()
            assert "/usr/share" in [bytes.fromhex(path).decode() for path in roots]
        return json.loads(subprocess.check_output([cli, "os-info", store]))


if __name__ == "__main__":
    cli = Path(sys.argv[1]).resolve() / "shroot"
    vendor = b'PRETTY_NAME="Vendor OS"\nVERSION_ID=42\nLOGO=vendor-logo\n'
    assets = {"usr/lib/os-release": vendor}
    expected = {"prettyName": "Vendor OS", "versionId": "42", "logo": "vendor-logo"}
    assert inspect(cli, assets, check_transport=True) == expected
    assert inspect(cli, {**assets, "etc/os-release": "../usr/lib/os-release"}) == expected
    override = b'PRETTY_NAME="Work \\"OS\\""\nLOGO=/usr/share/icons/hicolor/48x48/places/vendor-logo.png\n'
    assert inspect(cli, {**assets, "etc/os-release": override}) == {
        "prettyName": 'Work "OS"', "versionId": "", "logo": "/usr/share/icons/hicolor/48x48/places/vendor-logo.png"}
    assert inspect(cli, {"etc/os-release": b"PRETTY_NAME='$(not-executed)'\nLOGO=unknown\n"})["prettyName"] == "$(not-executed)"
    assert inspect(cli, {"etc/os-release": b"x"*17000, **assets}) == {"prettyName": "", "versionId": "", "logo": ""}
    print("PASS offline OS presentation: precedence, symlink, quoting, logo, missing and oversized data")
