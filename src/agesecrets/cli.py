"""Public CLI entry point and error boundary."""

import sys
from pathlib import Path
from typing import TYPE_CHECKING

from . import checks, operations
from .arguments import parse_args, split_argv
from .config import RepoConfig, load_config
from .errors import AgesecretsError, ExitCode
from .gitdiff import textconv
from .output import Result, emit

if TYPE_CHECKING:
    from argparse import Namespace
    from collections.abc import Callable

_COMMANDS: dict[str, "Callable[[RepoConfig, Namespace], Result | int]"] = {
    "init": operations.init,
    "edit": operations.edit,
    "set": operations.set_secrets,
    "rekey": operations.rekey,
    "decrypt": operations.decrypt,
    "git": operations.git,
    "diff": operations.git,
    "exec": operations.execute,
    "shell": operations.execute,
}


def _dispatch(config: RepoConfig, args: "Namespace") -> Result | int:
    match args.command:
        case "status" | "check":
            return checks.inspect_repo(config, strict=args.strict, decrypt=args.command == "check")
        case "doctor":
            return checks.doctor(config)
        case command:
            return _COMMANDS[command](config, args)


def main(argv: list[str] | None = None) -> int:
    """Run one command, keeping untrusted subprocess diagnostics out of reports."""
    argv = sys.argv[1:] if argv is None else argv
    match argv:
        case ["_textconv", path]:
            return textconv(Path(path))
    prefix, child, command = split_argv(argv)
    json_output = "--json" in prefix
    setup_started = False
    try:
        args = parse_args(prefix, child)
        command, json_output = args.command, args.json
        setup_started = True
        result = _dispatch(load_config(args), args)
    except AgesecretsError as exc:
        result = Result(error=exc)
    except KeyboardInterrupt:
        result = Result(error=AgesecretsError("interrupted", "Interrupted.", ExitCode.INTERRUPTED))
    except OSError:
        result = Result(
            error=AgesecretsError(
                "io_error", "A filesystem or subprocess operation failed.", ExitCode.RUNTIME
            )
        )
    if isinstance(result, int):
        return result
    code = emit(command, result, json_output=json_output)
    if setup_started and command in {"exec", "shell"} and code != ExitCode.INTERRUPTED:
        return 125
    return code
