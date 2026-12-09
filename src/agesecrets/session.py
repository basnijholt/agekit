"""Lazy, verified identity resolution with deterministic cleanup."""

from __future__ import annotations

import contextlib
import os
import shutil
import signal
import stat
import subprocess
import tempfile
from pathlib import Path
from typing import TYPE_CHECKING, Self

from . import age
from .errors import AgesecretsError, ExitCode
from .files import private_file
from .recipients import parse_recipient

if TYPE_CHECKING:
    from collections.abc import Callable
    from types import FrameType

    from .config import RepoConfig
    from .rules import Rule

_SIGNALS = (signal.SIGTERM, signal.SIGHUP)
_PREFIX = "agesecrets-session-"
_PRIVATE_DIR_MODE = 0o700


def _interrupt(signum: int, _frame: object) -> None:
    raise SystemExit(128 + signum)


def _runtime_root() -> Path:
    runtime = os.getenv("XDG_RUNTIME_DIR")
    if runtime:
        root = Path(runtime)
        if root.is_absolute() and root.is_dir() and os.access(root, os.W_OK | os.X_OK):
            return root.resolve()
    return Path(tempfile.gettempdir()).resolve()


def _reap(root: Path) -> None:
    with contextlib.suppress(OSError):
        for path in root.glob(f"{_PREFIX}*-*"):
            pid, _, suffix = path.name.removeprefix(_PREFIX).partition("-")
            if not suffix or not pid.isdecimal() or not 0 < int(pid) < 2**31:
                continue
            info = path.lstat()
            if (
                info.st_uid != os.getuid()
                or not stat.S_ISDIR(info.st_mode)
                or stat.S_IMODE(info.st_mode) != _PRIVATE_DIR_MODE
            ):
                continue
            try:
                os.kill(int(pid), 0)
            except ProcessLookupError:
                shutil.rmtree(path, ignore_errors=True)
            except PermissionError:
                continue


def op_skipped_for_ssh(config: RepoConfig) -> bool:
    """Check whether an SSH session suppresses 1Password by default."""
    return bool(os.getenv("SSH_CONNECTION") or os.getenv("SSH_TTY")) and not config.op_over_ssh


def op_enabled(config: RepoConfig) -> bool:
    """Check whether the 1Password CLI is allowed and installed."""
    return (
        not (config.no_op or config.no_input or op_skipped_for_ssh(config))
        and shutil.which("op") is not None
    )


def _from_op(document: str, timeout: float) -> bytes | None:
    with subprocess.Popen(  # noqa: S603
        ["op", "document", "get", document],  # noqa: S607
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        start_new_session=True,
    ) as process:
        try:
            data, _ = process.communicate(timeout=timeout)
        except BaseException:
            with contextlib.suppress(ProcessLookupError):
                os.killpg(process.pid, signal.SIGKILL)
            raise
        return data if process.returncode == 0 else None


class KeySession:
    """Resolve and verify an identity only on first use within a context."""

    def __init__(self, config: RepoConfig, rules: dict[str, Rule]) -> None:
        """Store verification inputs without unlocking or writing a key."""
        self._config = config
        self._rules = rules
        self._key: Path | None = None
        self._temp: tempfile.TemporaryDirectory[str] | None = None
        self._root = _runtime_root()
        self._handlers: dict[
            signal.Signals, signal.Handlers | int | Callable[[int, FrameType | None], object] | None
        ] = {}

    def __enter__(self) -> Self:
        """Install termination cleanup and reap dead sessions."""
        try:
            for sig in _SIGNALS:
                self._handlers[sig] = signal.signal(sig, _interrupt)
            _reap(self._root)
        except BaseException:
            self._cleanup()
            raise
        return self

    def __exit__(self, *exc: object) -> None:
        """Remove only identities owned by this session and restore signal handlers."""
        self._cleanup()

    def _cleanup(self) -> None:
        try:
            if self._temp is not None:
                self._temp.cleanup()
                self._temp = None
            self._key = None
        finally:
            for sig, handler in self._handlers.items():
                signal.signal(sig, handler)
            self._handlers.clear()

    def _destination(self) -> Path:
        if self._temp is None:
            self._temp = tempfile.TemporaryDirectory(
                prefix=f"{_PREFIX}{os.getpid()}-", dir=self._root
            )
        return Path(self._temp.name) / "key"

    def _verify(self, path: Path) -> None:
        recipient_file = self._config.recipient
        try:
            expected = (
                {parse_recipient(recipient_file.read_text(encoding="utf-8")).text}
                if recipient_file is not None
                else {r.text for rule in self._rules.values() for r in rule.recipients}
            )
        except (OSError, ValueError):
            raise AgesecretsError(
                "invalid_recipient", "Cannot read the personal recipient.", ExitCode.AUTH
            ) from None
        if age.public_key(path) not in expected:
            raise AgesecretsError(
                "identity_mismatch",
                "Identity does not match the expected recipient.",
                ExitCode.AUTH,
            )

    def _unlock_file(self, path: Path) -> Path:
        age.require_tty(no_input=self._config.no_input)
        if not path.is_file():
            raise AgesecretsError(
                "missing_identity", "Encrypted identity file does not exist.", ExitCode.AUTH
            )
        age.require_age()
        dest = self._destination()
        age.decrypt_passphrase_file(path, dest, no_input=self._config.no_input)
        return dest

    def _resolve(self) -> Path:
        config = self._config
        if config.identity is not None:
            path = config.identity
            if path.suffix == ".age":
                return self._unlock_file(path)
            try:
                info = path.stat()
            except OSError:
                raise AgesecretsError(
                    "missing_identity", "Identity file does not exist.", ExitCode.AUTH
                ) from None
            if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
                raise AgesecretsError(
                    "identity_permissions",
                    "Plaintext identity must be an owner-only regular file.",
                    ExitCode.AUTH,
                )
            age.require_age()
            return path
        if op_enabled(config):
            try:
                data = _from_op(config.op_document, config.op_timeout)
            except (OSError, subprocess.TimeoutExpired):
                data = None
            if data is not None:
                age.require_age()
                dest = self._destination()
                with private_file(dest) as stream:
                    stream.write(data)
                return dest
        if config.locked_key is None:
            raise AgesecretsError(
                "missing_identity",
                "No usable identity found.",
                ExitCode.AUTH,
                "Use --identity or configure a personal key.",
            )
        return self._unlock_file(config.locked_key)

    @property
    def identity(self) -> Path:
        """Return the verified identity, unlocking at most once on the first access."""
        if not self._handlers:
            raise RuntimeError("KeySession must be entered before unlocking.")
        if self._key is None:
            path = self._resolve()
            self._verify(path)
            self._key = path
        return self._key
