"""Small, sanitized subprocess adapters for the age tools."""

import os
import re
import shutil
import subprocess
import termios
from contextlib import suppress
from pathlib import Path

from .errors import AgesecretsError, ExitCode
from .files import private_file
from .recipients import parse_recipient


def require_age() -> None:
    """Require age >= 1.3 and working post-quantum key generation."""
    if shutil.which("age") and shutil.which("age-keygen"):
        version = _run(["age", "--version"])
        match = re.match(rb"v?(\d+)\.(\d+)\.(\d+)", version.stdout)
        if version.returncode == 0 and match and tuple(map(int, match.groups())) >= (1, 3, 0):
            probe = subprocess.run(
                ["age-keygen", "-pq"],  # noqa: S607
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                start_new_session=True,
                check=False,
            )
            if probe.returncode == 0:
                return
    raise AgesecretsError(
        "missing_age", "Install age >= 1.3.0 with post-quantum support.", ExitCode.DEPENDENCY
    )


def _open_tty(*, no_input: bool) -> int:
    if not no_input:
        try:
            return os.open("/dev/tty", os.O_RDWR | os.O_NOCTTY)
        except OSError:
            pass
    raise AgesecretsError(
        "input_required",
        "Passphrase input requires an interactive terminal.",
        ExitCode.AUTH,
        "Provide a verified plaintext --identity for unattended use.",
    )


def require_tty(*, no_input: bool) -> None:
    """Fail before invoking a tool that needs a controlling terminal."""
    os.close(_open_tty(no_input=no_input))


def _run(command: list[str], *, data: bytes | None = None) -> subprocess.CompletedProcess[bytes]:
    return subprocess.run(  # noqa: S603
        command,
        input=data,
        stdin=subprocess.DEVNULL if data is None else None,
        capture_output=True,
        start_new_session=True,
        check=False,
    )


def public_key(key_path: Path) -> str:
    """Derive one normalized public recipient from an identity file."""
    result = _run(["age-keygen", "-y", str(key_path)])
    try:
        if result.returncode:
            raise ValueError
        return parse_recipient(result.stdout.decode()).text
    except ValueError:
        raise AgesecretsError(
            "invalid_identity", "Could not derive a recipient from the identity.", ExitCode.AUTH
        ) from None


def keygen_pq(out_path: Path) -> None:
    """Generate a post-quantum identity into a new owner-only file."""
    result = _run(["age-keygen", "-pq"])
    if result.returncode:
        raise AgesecretsError(
            "keygen_failed", "Could not generate a post-quantum identity.", ExitCode.RUNTIME
        )
    with private_file(out_path) as stream:
        stream.write(result.stdout)


def encrypt_bytes(plaintext: bytes, recipients: tuple[str, ...], *, armor: bool) -> bytes:
    """Encrypt a memory buffer without writing plaintext to disk."""
    args = ["age", "-e"]
    if armor:
        args.append("-a")
    for recipient in recipients:
        args.extend(["-r", recipient])
    result = _run(args, data=plaintext)
    if result.returncode:
        raise AgesecretsError(
            "encrypt_failed", "age could not encrypt the target.", ExitCode.RUNTIME
        )
    return result.stdout


def _decrypt_args(path: Path, identity: Path) -> list[str]:
    return ["age", "-d", "-i", str(identity), "--", str(path)]


def decrypt_bytes(ciphertext_path: Path, identity_path: Path) -> bytes:
    """Decrypt a ciphertext to memory, suppressing all age diagnostics."""
    result = _run(_decrypt_args(ciphertext_path, identity_path))
    if result.returncode:
        raise AgesecretsError(
            "decrypt_failed", "Could not decrypt with the current identity.", ExitCode.CHECK
        )
    return result.stdout


def verify_decrypt(path: Path, identity_path: Path) -> bool:
    """Authenticate and discard the entire plaintext without exposing it to Python."""
    return (
        subprocess.run(  # noqa: S603
            _decrypt_args(path, identity_path),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
            check=False,
        ).returncode
        == 0
    )


def _passphrase_file(args: list[str], src: Path, dst: Path, *, no_input: bool) -> None:
    fd = _open_tty(no_input=no_input)
    try:
        settings = termios.tcgetattr(fd)
        try:
            with private_file(dst) as stream:
                result = subprocess.run(  # noqa: S603
                    ["age", *args, "--", str(src)],  # noqa: S607
                    stdin=subprocess.DEVNULL,
                    stdout=stream,
                    stderr=subprocess.DEVNULL,
                    check=False,
                )
        finally:
            # age may be interrupted while echo is off. The TTY may also be gone on HUP.
            with suppress(termios.error):
                termios.tcsetattr(fd, termios.TCSANOW, settings)
    finally:
        os.close(fd)
    if result.returncode:
        dst.unlink()
        raise AgesecretsError(
            "passphrase_failed", "age could not complete the passphrase operation.", ExitCode.AUTH
        )


def encrypt_passphrase_file(
    src: Path, dst: Path, *, armor: bool = True, no_input: bool = False
) -> None:
    """Write a new passphrase-encrypted identity backup using the controlling tty."""
    _passphrase_file(["-p", "-a"] if armor else ["-p"], src, dst, no_input=no_input)


def decrypt_passphrase_file(src: Path, dst: Path, *, no_input: bool = False) -> None:
    """Unlock a backup into a new owner-only file using the controlling tty."""
    _passphrase_file(["-d"], src, dst, no_input=no_input)
