"""Private file creation and staged atomic replacement."""

import errno
import os
import stat
import tempfile
from contextlib import contextmanager, suppress
from pathlib import Path
from typing import TYPE_CHECKING

from .errors import AgesecretsError, ExitCode

if TYPE_CHECKING:
    from collections.abc import Generator, Iterable, Mapping
    from typing import BinaryIO

_UNSUPPORTED_DIR_SYNC = {
    errno.EINVAL,
    errno.EBADF,
    errno.EPERM,
    errno.EACCES,
    errno.EROFS,
    errno.ENOTSUP,
    errno.EOPNOTSUPP,
}


def _open_private(path: Path) -> int:
    return os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)


@contextmanager
def private_file(path: Path) -> "Generator[BinaryIO, None, None]":
    """Create a new owner-only file without opening existing paths or symlinks."""
    with os.fdopen(_open_private(path), "wb") as stream:
        yield stream


def read_regular(path: Path) -> bytes:
    """Read a regular file without following a final symlink or blocking on a FIFO."""
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as stream:
        if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
            raise OSError
        return stream.read()


def require_regular_target(path: Path) -> None:
    """Reject non-regular targets (including dangling symlinks)."""
    try:
        mode = path.lstat().st_mode
    except FileNotFoundError:
        return
    if not stat.S_ISREG(mode):
        raise AgesecretsError("unsafe_target", "Target must be a regular file.", ExitCode.USAGE)


def require_private_identity(path: Path) -> None:
    """Reject plaintext identities that are not owner-only regular files."""
    try:
        info = path.lstat()
    except OSError:
        raise AgesecretsError(
            "missing_identity", "Identity file does not exist.", ExitCode.AUTH
        ) from None
    if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
        raise AgesecretsError(
            "identity_permissions",
            "Plaintext identity must be an owner-only regular file.",
            ExitCode.AUTH,
        )


def check_target_conflicts(paths: "Iterable[Path]") -> None:
    """Reject batches that would need a target to be both a file and a directory."""
    targets = {path.resolve() for path in paths}
    if any(parent in targets for path in targets for parent in path.parents):
        raise AgesecretsError(
            "unsafe_target",
            "Target paths must not overlap as files and directories.",
            ExitCode.USAGE,
        )


def _write_private(path: Path, data: bytes) -> None:
    fd = _open_private(path)
    try:
        try:
            with os.fdopen(fd, "wb", closefd=False) as stream:
                stream.write(data)
                stream.flush()
                os.fsync(fd)
        finally:
            os.close(fd)
    except BaseException:
        # Only remove the file if its exclusive creation succeeded.
        with suppress(OSError):
            path.unlink()
        raise


def write_new_file(path: Path, data: bytes, *, staging_dir: Path) -> None:
    """Publish a private file without clobbering; stage only in the session."""
    path.parent.mkdir(parents=True, exist_ok=True)
    stage = staging_dir / "plaintext"
    _write_private(stage, data)
    try:
        try:
            os.link(stage, path)
        except OSError as exc:
            if exc.errno != errno.EXDEV:
                raise
            # No atomic publication across filesystems: create the final path exclusively.
            _write_private(path, data)
    finally:
        stage.unlink()


def _sync_directory(directory: Path) -> None:
    try:
        fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
    except OSError as exc:
        if exc.errno not in _UNSUPPORTED_DIR_SYNC:
            raise


def replace_files(files: "Mapping[Path, bytes]") -> None:
    """Stage all outputs in their destination directories, then replace per file."""
    check_target_conflicts(files)
    staged: dict[Path, Path] = {}
    for path in files:
        require_regular_target(path)
    mask = os.umask(0o777)
    os.umask(mask)
    mode = 0o666 & ~mask
    try:
        for path, data in files.items():
            path.parent.mkdir(parents=True, exist_ok=True)
            with tempfile.NamedTemporaryFile(
                dir=path.parent, prefix=".agesecrets-", delete=False
            ) as stream:
                staged[path] = Path(stream.name)
                stream.write(data)
                stream.flush()
                os.fchmod(stream.fileno(), mode)
                os.fsync(stream.fileno())
        for path, temp in staged.items():
            temp.replace(path)
        for directory in {path.parent for path in staged}:
            _sync_directory(directory)
    finally:
        for temp in staged.values():
            temp.unlink(missing_ok=True)
