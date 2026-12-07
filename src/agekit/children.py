"""Interactive subprocess lifetimes and exit code handling."""

import os
import shlex
import signal
import subprocess
import time
from contextlib import contextmanager, suppress
from pathlib import Path
from typing import TYPE_CHECKING

from .errors import AgekitError, ExitCode

if TYPE_CHECKING:
    from collections.abc import Iterator


def _ignore_interrupt(_signum: int, _frame: object) -> None:
    # A callable (unlike SIG_IGN) resets to the default disposition on exec.
    pass


def _set_foreground(tty: int, group: int) -> None:
    while True:
        try:
            os.tcsetpgrp(tty, group)
        except InterruptedError:
            # On Darwin the job-control stop can interrupt the ioctl instead of restarting it.
            continue
        return


def _return_terminal(tty: int, child_group: int) -> None:
    if os.tcgetpgrp(tty) != child_group:
        return  # A background job must not take the terminal from the shell.
    # Only the hand-back is allowed to change foreground groups from the background.
    previous = signal.pthread_sigmask(signal.SIG_BLOCK, {signal.SIGTTOU})
    try:
        _set_foreground(tty, os.getpgrp())
    finally:
        signal.pthread_sigmask(signal.SIG_SETMASK, previous)


@contextmanager
def _controlling_tty() -> "Iterator[int | None]":
    try:
        tty = os.open("/dev/tty", os.O_RDWR | os.O_NOCTTY)
    except OSError:
        yield None
        return
    try:
        yield tty
    finally:
        os.close(tty)


def _signal_group(group: int, signum: int) -> bool:
    try:
        os.killpg(group, signum)
    except (ProcessLookupError, PermissionError):
        # Darwin can return EPERM for a group that contains only zombies.
        return False
    return True


def _wait_child(process: "subprocess.Popen[bytes]", tty: int | None) -> int:
    if tty is None:
        return process.wait()
    group = os.getpgrp()
    if os.tcgetpgrp(tty) == group:
        _set_foreground(tty, process.pid)
    while True:
        _, status = os.waitpid(process.pid, os.WUNTRACED)
        if not os.WIFSTOPPED(status):
            process.returncode = os.waitstatus_to_exitcode(status)
            return process.returncode
        if os.WSTOPSIG(status) in {signal.SIGTTIN, signal.SIGTTOU}:
            if os.tcgetpgrp(tty) != process.pid:
                # If we're still in the background, the kernel stops our job on
                # SIGTTOU here until the shell foregrounds it; then the ioctl can complete.
                _set_foreground(tty, process.pid)
        else:
            _return_terminal(tty, process.pid)
            os.kill(os.getpid(), signal.SIGTSTP)
            if os.tcgetpgrp(tty) == group:
                _set_foreground(tty, process.pid)
        _signal_group(process.pid, signal.SIGCONT)


def _stop_child(process: "subprocess.Popen[bytes]", signum: int) -> None:
    _signal_group(process.pid, signum)
    _signal_group(process.pid, signal.SIGCONT)
    deadline = time.monotonic() + 1
    while time.monotonic() < deadline:
        process.poll()
        if not _signal_group(process.pid, 0):
            break
        time.sleep(0.02)
    else:
        # The leader may have exited while descendants are still using the key.
        _signal_group(process.pid, signal.SIGKILL)
    process.wait()


def _finish_child(
    process: "subprocess.Popen[bytes]", tty: int | None, cancelled: int | None
) -> None:
    try:
        if cancelled is not None or process.returncode is None:
            _stop_child(process, cancelled or signal.SIGTERM)
    finally:
        if tty is not None:
            with suppress(OSError):
                _return_terminal(tty, process.pid)


def run_child(
    argv: list[str],
    cwd: Path,
    child_env: dict[str, str] | None = None,
    *,
    cancel_on_sigint: bool = False,
) -> int:
    """Supervise a command in its own process group without detaching its terminal."""
    process: subprocess.Popen[bytes] | None = None
    cancelled: int | None = None

    def cancel(signum: int, _frame: object) -> None:
        nonlocal cancelled
        if cancelled is None:
            cancelled = signum
            if process is not None:
                raise SystemExit(128 + signum)

    with _controlling_tty() as tty:
        on_sigint = cancel if cancel_on_sigint else _ignore_interrupt
        handlers = {signal.SIGINT: signal.signal(signal.SIGINT, on_sigint)}
        try:
            for sig in (signal.SIGTERM, signal.SIGHUP):
                handlers[sig] = signal.signal(sig, cancel)
            process = subprocess.Popen(argv, cwd=cwd, env=child_env, process_group=0)  # noqa: S603
            if cancelled is not None:
                raise SystemExit(128 + cancelled)
            status = _wait_child(process, tty)
        finally:
            child, process = process, None  # Do not interrupt shutdown on repeated signals.
            try:
                if child is not None:
                    _finish_child(child, tty, cancelled)
            finally:
                for sig, handler in handlers.items():
                    signal.signal(sig, handler)
    return 128 - status if status < 0 else status


def run_editor(path: Path, cwd: Path) -> int:
    """Launch the configured editor, disabling common Vim persistence features."""
    try:
        command = shlex.split(os.getenv("VISUAL") or os.getenv("EDITOR") or "vi")
        if not command:
            raise ValueError
    except ValueError:
        raise AgekitError(
            "invalid_editor", "VISUAL or EDITOR is not a valid command.", ExitCode.USAGE
        ) from None
    if Path(command[0]).name in {"vi", "vim", "nvim"}:
        command.extend(
            ["-n", "-i", "NONE", "--cmd", "set nobackup nowritebackup noundofile noswapfile"]
        )
    return run_child([*command, str(path)], cwd)
