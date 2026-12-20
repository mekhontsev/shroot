"""Streaming input checks and publication for host-side image fixtures."""
from contextlib import contextmanager
import hashlib
from pathlib import Path
import tarfile
import tempfile


class FixtureDirectories:
    """Declare searchable parents before children, even for empty subtrees."""

    def __init__(self, archive):
        self.archive = archive
        self.declared = {Path('.')}

    def add(self, path):
        path = Path(path)
        if path.is_absolute() or '..' in path.parts:
            raise ValueError(f'not a fixture directory: {path}')
        if path in self.declared:
            return
        self.add(path.parent)
        entry = tarfile.TarInfo(str(path))
        entry.type = tarfile.DIRTYPE
        entry.mode = 0o1777 if path == Path('tmp') else 0o755
        self.archive.addfile(entry)
        self.declared.add(path)


@contextmanager
def new_tree(destination):
    """Keep incomplete, non-resumable fixtures out of the requested location."""
    destination.parent.mkdir(parents=True, exist_ok=True)
    if destination.exists() or destination.is_symlink():
        raise FileExistsError(destination)
    with tempfile.TemporaryDirectory(dir=destination.parent, prefix='.fixture-') as name:
        tree = Path(name)
        yield tree
        tree.rename(destination)


def file_sha256(path):
    with path.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def copy_hashed(source, target, *, limit=None):
    digest = hashlib.sha256()
    size = 0
    while chunk := source.read(1024 * 1024):
        size += len(chunk)
        if limit is not None and size > limit:
            raise ValueError(f'fixture exceeds {limit} bytes')
        target.write(chunk)
        digest.update(chunk)
    return digest.hexdigest(), size
