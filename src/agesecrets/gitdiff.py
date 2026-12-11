"""Command-local Git text conversion, without persistent plaintext cache."""

import os
import shlex
import shutil
import sys
from dataclasses import dataclass
from pathlib import Path

from . import age
from .children import run_child
from .errors import AgesecretsError, ExitCode
from .output import color_enabled

_KEY = "AGESECRETS_TEXTCONV_KEY"
_FALLBACK = b"(not decryptable with current identity)\n"
_TEXTCONV_COMMANDS = {"diff", "log", "show", "blame", "grep"}
_GIT_VALUES = {
    "-C",
    "-c",
    "--git-dir",
    "--work-tree",
    "--namespace",
    "--super-prefix",
    "--config-env",
    "--attr-source",
    "--shallow-file",
}
_GIT_FLAGS = {
    "-p",
    "--paginate",
    "-P",
    "--no-pager",
    "--bare",
    "--no-replace-objects",
    "--no-lazy-fetch",
    "--no-optional-locks",
    "--no-advice",
    "--literal-pathspecs",
    "--no-literal-pathspecs",
    "--glob-pathspecs",
    "--noglob-pathspecs",
    "--icase-pathspecs",
}
_OUTPUT_COMMANDS = {"diff", "log", "show", "blame"}


def require_git() -> None:
    """Check for the Git executable."""
    if not shutil.which("git"):
        raise AgesecretsError("missing_git", "Install git.", ExitCode.DEPENDENCY)


@dataclass(frozen=True, slots=True)
class GitCommand:
    """Validated Git global arguments and subcommand tail."""

    options: list[str]
    command: list[str]
    color_insert: int
    explicit_color: bool

    @property
    def uses_textconv(self) -> bool:
        """Only allow text conversion for explicit read-only commands."""
        return bool(self.command and self.command[0] in _TEXTCONV_COMMANDS)


def _git_globals(args: list[str]) -> tuple[int, bool]:
    explicit_color = False
    tokens = iter(enumerate(args))
    for index, arg in tokens:
        flag, sep, value = arg.partition("=")
        if arg in _GIT_FLAGS or (sep and flag == "--exec-path"):
            continue
        if flag in _GIT_VALUES:
            if not sep:
                operand = next(tokens, None)
                if operand is None:
                    raise AgesecretsError(
                        "git_arguments", "Missing Git option value.", ExitCode.USAGE
                    )
                _, value = operand
        elif arg.startswith(("-C", "-c")):
            flag, value = arg[:2], arg[2:]
        else:
            return index, explicit_color
        if flag in {"-c", "--config-env"}:
            key = value.partition("=")[0].lower()
            if key in {"diff.age.cachetextconv", "diff.age.textconv"}:
                raise AgesecretsError(
                    "git_config", "Cannot override the agesecrets Git diff driver.", ExitCode.USAGE
                )
            explicit_color |= key in {"color.ui", "color.diff"}
    return len(args), explicit_color


def parse_git(args: list[str], *, diff: bool = False) -> GitCommand:
    """Validate Git arguments before any identity is unlocked."""
    index, explicit_color = (0, False) if diff else _git_globals(args)
    command = ["diff", *args] if diff else args[index:]
    if command and command[0] in _OUTPUT_COMMANDS:
        # In a diff-producing command, -- may be an option operand rather than
        # a path separator. Reject output options even after it.
        for arg in command[1:]:
            option = arg.partition("=")[0]
            if option.startswith("--o") and "--output".startswith(option):
                raise AgesecretsError(
                    "git_output", "Decrypted Git output cannot use --output.", ExitCode.USAGE
                )
    color_insert = 1
    if command[:1] == ["diff"]:
        for position, arg in enumerate(command[1:], 1):
            if arg == "--":
                break
            if arg.partition("=")[0] == "--color":
                color_insert = position + 1
    return GitCommand(args[:index], command, color_insert, explicit_color)


def _textconv_command() -> str:
    package_root = str(Path(__file__).resolve().parent.parent)
    launcher = (
        f"import sys; sys.path.append({package_root!r}); "
        "from agesecrets.cli import main; raise SystemExit(main(['_textconv', *sys.argv[1:]]))"
    )
    return shlex.join([sys.executable, "-I", "-S", "-c", launcher])


def run_git(cwd: Path, key: Path | None, git: GitCommand) -> int:
    """Run Git with an ephemeral textconv and an unconditional cache override."""
    require_git()
    child_env = os.environ.copy()
    child_env.pop(_KEY, None)
    # Git tries to execute an empty command. Use a shell no-op instead; the trailing
    # space makes Git invoke a shell, so no executable from PATH is needed.
    command = ": "
    if key is not None and git.uses_textconv:
        child_env[_KEY] = str(key)
        command = _textconv_command()
    driver_args = ["-c", f"diff.age.textconv={command}", "-c", "diff.age.cachetextconv=false"]
    child_args = git.command.copy()
    no_color = not color_enabled()
    color_args = ["-c", "color.ui=never"] if no_color else []
    if no_color and not git.explicit_color:
        color_args.extend(["-c", "color.diff=never"])
        if child_args[:1] == ["diff"]:
            # Override color flags without adding an option after bare path operands.
            child_args.insert(git.color_insert, "--no-color")
    return run_child(
        ["git", *color_args, *git.options, *driver_args, *child_args],
        cwd,
        child_env,
        cancel_on_sigint=True,
    )


def textconv(path: Path) -> int:
    """Decrypt using only the dedicated session variable; never attempt unlock."""
    key = os.getenv(_KEY)
    try:
        payload = age.decrypt_bytes(path.absolute(), Path(key).absolute()) if key else _FALLBACK
    except (AgesecretsError, OSError):
        payload = _FALLBACK
    sys.stdout.buffer.write(payload)
    return 0
