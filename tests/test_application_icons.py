"""Resolve application artwork through the guest VFS, without any executable in the image."""
import base64
import gzip
import io
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile

PNG = base64.b64decode("iVBORw0KGgoAAAANSUhEUgAAAAIAAAABCAIAAAB7QOjdAAAAD0lEQVR4nGP4z8DA8J8BAAf/Af8Bf4mnAAAAAElFTkSuQmCC")
SVG = b'<?xml version="1.0"?>\n<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 48 48"><rect width="48" height="48"/></svg>\n'
SVGZ = gzip.compress(SVG)
OTHER = SVG.replace(b'width="48"', b'width="24"')


def store(tmp, files):
    archive, path = Path(tmp) / "root.tar", Path(tmp) / "image"
    with tarfile.open(archive, "w") as tar:
        for name, data in files.items():
            entry = tarfile.TarInfo(name)
            if isinstance(data, str):
                entry.type, entry.linkname = tarfile.SYMTYPE, data
                tar.addfile(entry)
            else:
                entry.size = len(data)
                tar.addfile(entry, io.BytesIO(data))
    subprocess.run([cli, "rootfs", archive, path], check=True, stdout=subprocess.DEVNULL)
    return path


def icon(path, name):
    return bytes.fromhex(subprocess.check_output([cli, "icon", path, name]).decode().strip())


if __name__ == "__main__":
    cli = Path(sys.argv[1]).resolve() / "shroot"
    icons = "usr/share/icons/"
    files = {
        "etc/passwd": b"root:x:0:0:root:/root:/bin/sh\n",
        icons + "hicolor/48x48/apps/fixed.png": PNG,
        icons + "hicolor/scalable/apps/fixed.svg": SVG,
        icons + "hicolor/scalable/apps/scalable.svg": SVG,
        icons + "hicolor/scalable/apps/packed.svgz": SVGZ,
        icons + "breeze/apps/48/themed.svg": SVG,
        icons + "breeze/apps/48/linked.svg": "../../../hicolor/scalable/apps/scalable.svg",
        icons + "Adwaita/48x48/apps/both.png": PNG,
        icons + "breeze/apps/48/both.svg": SVG,
        icons + "hicolor/48x48/apps/large.png": PNG + b"\0" * 17000,
        icons + "breeze/apps/48/large.svg": SVG,
        icons + "breeze/apps/48/text.svg": b"not artwork\n",
        icons + "breeze/apps/48/huge.svg": SVG + b" " * (96 * 1024),
        icons + "default/apps/48/alias.svg": SVG,
        icons + "breeze/preferences/32/preferences-desktop-emoticons.svg": SVG,
        icons + "breeze/categories/32/both-contexts.svg": OTHER,
        icons + "breeze/apps/48/both-contexts.svg": SVG,
        icons + "Adwaita/scalable/places/user-home.svg": SVG,
    }
    with tempfile.TemporaryDirectory(prefix="shroot-icons-") as tmp:
        image = store(tmp, files)
        assert icon(image, "fixed") == PNG, "a fixed-size hicolor PNG keeps precedence"
        assert icon(image, "scalable") == SVG, "hicolor scalable artwork"
        assert icon(image, "packed") == SVGZ, "gzip-compressed scalable artwork is returned unchanged"
        assert icon(image, "themed") == SVG, "a Breeze-style apps/SIZE directory"
        assert icon(image, "linked") == SVG, "theme symlinks resolve inside the guest"
        assert icon(image, "both") == PNG, "themes are searched in name order"
        assert icon(image, "large") == SVG, "an oversized PNG yields to scalable artwork"
        assert icon(image, "text") == b"", "an .svg file must contain SVG"
        assert icon(image, "huge") == b"", "scalable artwork keeps its size bound"
        assert icon(image, "alias") == b"", "the default theme alias is not searched"
        assert icon(image, "preferences-desktop-emoticons") == SVG, "another context of a Breeze-style theme"
        assert icon(image, "user-home") == SVG, "another context of a SIZExSIZE-style theme"
        assert icon(image, "both-contexts") == SVG, "application artwork precedes other contexts"
        assert icon(image, "themed.png") == b"", "an explicit PNG name has no scalable alternative"
        assert icon(image, "missing") == b""
    print("PASS application artwork: hicolor PNG precedence, scalable, gzip, themes, contexts, symlinks and bounds")
