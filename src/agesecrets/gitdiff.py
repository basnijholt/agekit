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
# These common diff switches never consume a separate value. For other switches,
# treat an immediately following bare -- conservatively: no-index diff can
# consume it as a value instead of treating it as a pathspec separator.
_DIFF_SWITCHES = {
    "--",
    "-p",
    "--cached",
    "--staged",
    "--patch",
    "--stat",
    "--no-index",
    "--textconv",
    "--no-textconv",
    "--color",
    "--no-color",
}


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

    @property
    def uses_textconv(self) -> bool:
        """Only allow text conversion for explicit read-only commands."""
        return bool(self.command and self.command[0] in _TEXTCONV_COMMANDS)


def _git_command_index(args: list[str]) -> int:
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
            return index
        if flag in {"-c", "--config-env"} and value.partition("=")[0].lower() in {
            "diff.age.cachetextconv",
            "diff.age.textconv",
        }:
            raise AgesecretsError(
                "git_config", "Cannot override the agesecrets Git diff driver.", ExitCode.USAGE
            )
    return len(args)


def parse_git(args: list[str], *, diff: bool = False) -> GitCommand:
    """Validate Git arguments before any identity is unlocked."""
    index = 0 if diff else _git_command_index(args)
    command = ["diff", *args] if diff else args[index:]
    color_insert = 1
    if command and command[0] in _TEXTCONV_COMMANDS:
        before_separator = True
        for position, arg in enumerate(command[1:], 1):
            if arg == "--":
                before_separator = False
                previous = command[position - 1]
                if (
                    command[0] != "diff"
                    or not previous.startswith("-")
                    or previous in _DIFF_SWITCHES
                    or "=" in previous
                ):
                    break
                continue
            option = arg.partition("=")[0]
            # Git also accepts unambiguous abbreviations of --output.
            if option.startswith("--o") and "--output".startswith(option):
                raise AgesecretsError(
                    "git_output", "Decrypted Git output cannot use --output.", ExitCode.USAGE
                )
            if before_separator and option == "--color":
                color_insert = position + 1
    return GitCommand(args[:index], command, color_insert)


def _textconv_command() -> str:
    package_root = str(Path(__file__).resolve().parent.parent)
    launcher = (
        f"import sys; sys.path.insert(0, {package_root!r}); "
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
    color_args = ["-c", "color.ui=never", "-c", "color.diff=never"] if no_color else []
    if child_args[:1] == ["diff"] and no_color:
        # Override any color flags without adding an option after bare path operands.
        child_args.insert(git.color_insert, "--no-color")
    return run_child(
        ["git", *git.options, *color_args, *driver_args, *child_args],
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
