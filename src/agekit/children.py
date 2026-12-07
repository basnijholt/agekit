"""Interactive subprocess lifetimes and exit code handling."""

import os
import shlex
import signal
import subprocess
from pathlib import Path

from .errors import AgekitError, ExitCode


def _ignore_interrupt(_signum: int, _frame: object) -> None:
    # A callable (unlike SIG_IGN) resets to the default disposition on exec.
    pass


def run_child(argv: list[str], cwd: Path, child_env: dict[str, str] | None = None) -> int:
    """Let the foreground child process handle Ctrl-C and return its exit code."""
    previous = signal.signal(signal.SIGINT, _ignore_interrupt)
    try:
        status = subprocess.run(argv, cwd=cwd, env=child_env, check=False).returncode  # noqa: S603
    finally:
        signal.signal(signal.SIGINT, previous)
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
