"""Interactive subprocess lifetimes and exit code handling."""

import os
import shlex
import signal
import stat
import subprocess
import time
from contextlib import contextmanager, suppress
from pathlib import Path
from typing import TYPE_CHECKING

from .errors import AgesecretsError, ExitCode

if TYPE_CHECKING:
    from collections.abc import Callable, Generator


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
def _controlling_tty(*, required: bool) -> "Generator[int | None, None, None]":
    try:
        tty = os.open("/dev/tty", os.O_RDWR | os.O_NOCTTY)
    except OSError:
        if required:
            raise AgesecretsError(
                "input_required", "The editor needs a controlling terminal.", ExitCode.AUTH
            ) from None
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


def _has_pipe() -> bool:
    for fd in (0, 1, 2):
        with suppress(OSError):
            if stat.S_ISFIFO(os.fstat(fd).st_mode):
                return True
    return False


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


def _stop_child(process: "subprocess.Popen[bytes]", signum: int, *, shared_group: bool) -> None:
    if shared_group:
        # In a shell pipeline we don't own the group and must not signal its other members.
        process.send_signal(signum)
        process.send_signal(signal.SIGCONT)
        try:
            process.wait(timeout=1)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()
        return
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
    process: "subprocess.Popen[bytes]",
    tty: int | None,
    cancelled: int | None,
    *,
    shared_group: bool,
) -> None:
    try:
        if cancelled is not None or process.returncode is None:
            _stop_child(process, cancelled or signal.SIGTERM, shared_group=shared_group)
    finally:
        if tty is not None:
            with suppress(OSError):
                _return_terminal(tty, process.pid)


@contextmanager
def _child_signals(
    interrupt: "Callable[[int, object], None]", cancel: "Callable[[int, object], None]"
) -> "Generator[None, None, None]":
    handlers = {}
    try:
        for sig, handler in (
            (signal.SIGINT, interrupt),
            (signal.SIGTERM, cancel),
            (signal.SIGHUP, cancel),
        ):
            handlers[sig] = signal.signal(sig, handler)
        yield
    finally:
        for sig, previous in handlers.items():
            signal.signal(sig, previous)


def run_child(
    argv: list[str],
    cwd: Path,
    child_env: dict[str, str] | None = None,
    *,
    cancel_on_sigint: bool = False,
    terminal_io: bool = False,
) -> int:
    """Supervise a command without detaching it from its controlling terminal."""
    process: subprocess.Popen[bytes] | None = None
    cancelled: int | None = None

    def cancel(signum: int, _frame: object) -> None:
        nonlocal cancelled
        if cancelled is None:
            cancelled = signum
            if process is not None:
                raise SystemExit(128 + signum)

    with _controlling_tty(required=terminal_io) as tty:
        # Both sides of a pipeline need access to the shell job's terminal.
        shared_group = tty is not None and _has_pipe()
        job_tty = None if shared_group else tty
        editor_tty = tty if terminal_io else None

        def interrupt(signum: int, frame: object) -> None:
            if cancel_on_sigint or tty is None:
                cancel(signum, frame)

        with _child_signals(interrupt, cancel):
            try:
                process = subprocess.Popen(  # noqa: S603
                    argv,
                    cwd=cwd,
                    env=child_env,
                    process_group=-1 if shared_group else 0,
                    stdin=editor_tty,
                    stdout=editor_tty,
                    stderr=editor_tty,
                )
                if cancelled is not None:
                    raise SystemExit(128 + cancelled)
                status = _wait_child(process, job_tty)
            finally:
                child, process = process, None  # Do not interrupt shutdown on repeated signals.
                if child is not None:
                    _finish_child(child, job_tty, cancelled, shared_group=shared_group)
    return 128 - status if status < 0 else status


def run_editor(path: Path, cwd: Path) -> int:
    """Launch the configured editor, disabling common Vim persistence features."""
    try:
        command = shlex.split(os.getenv("VISUAL") or os.getenv("EDITOR") or "vi")
        if not command:
            raise ValueError
    except ValueError:
        raise AgesecretsError(
            "invalid_editor", "VISUAL or EDITOR is not a valid command.", ExitCode.USAGE
        ) from None
    if Path(command[0]).name in {"vi", "vim", "nvim"}:
        command.extend(
            [
                "-u",
                "NONE",
                "-n",
                "-i",
                "NONE",
                "--cmd",
                "set nobackup nowritebackup noundofile noswapfile nomodeline",
            ]
        )
    return run_child([*command, str(path)], cwd, terminal_io=True)
