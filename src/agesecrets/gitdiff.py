"""Command-local Git text conversion, without persistent plaintext cache."""

import os
import shlex
import shutil
import sys
from pathlib import Path

from . import age
from .children import run_child
from .errors import AgesecretsError, ExitCode
from .output import color_enabled

_KEY = "AGESECRETS_TEXTCONV_KEY"
_FALLBACK = b"(not decryptable with current identity)\n"
_GIT_VALUES = {
    "-C",
    "-c",
    "--git-dir",
    "--work-tree",
    "--namespace",
    "--super-prefix",
    "--config-env",
    "--attr-source",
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
    "--glob-pathspecs",
    "--noglob-pathspecs",
    "--icase-pathspecs",
}


def require_git() -> None:
    """Check for the Git executable."""
    if not shutil.which("git"):
        raise AgesecretsError("missing_git", "Install git.", ExitCode.DEPENDENCY)


def _validate_options(args: list[str]) -> None:
    protected = {"diff.age.cachetextconv", "diff.age.textconv"}
    for index, arg in enumerate(args):
        if arg == "--":
            break
        value = ""
        if arg in {"-c", "--config-env"} and index + 1 < len(args):
            value = args[index + 1]
        elif arg.startswith("--config-env="):
            value = arg.removeprefix("--config-env=")
        elif arg.startswith("-c"):
            value = arg.removeprefix("-c")
        if value.partition("=")[0].lower() in protected:
            raise AgesecretsError(
                "git_config", "Cannot override the agesecrets Git diff driver.", ExitCode.USAGE
            )


def git_uses_textconv(args: list[str], *, diff: bool = False) -> bool:
    """Allow textconv only for an explicit diff or a recognized read-only Git command."""
    if diff:
        return True
    tokens = iter(args)
    for arg in tokens:
        flag, sep, _ = arg.partition("=")
        if arg in _GIT_FLAGS or (sep and flag == "--exec-path"):
            continue
        if flag in _GIT_VALUES:
            if not sep:
                next(tokens, None)
        elif not arg.startswith(("-C", "-c")):
            return arg in {"diff", "log", "show", "blame", "grep"}
    return False


def run_git(cwd: Path, key: Path | None, args: list[str], *, diff: bool = False) -> int:
    """Run Git with an ephemeral textconv and an unconditional cache override."""
    require_git()
    if not diff:
        _validate_options(args)
    child_env = os.environ.copy()
    driver_args = ["-c", "diff.age.cachetextconv=false"]
    child_env.pop(_KEY, None)
    if key is not None and git_uses_textconv(args, diff=diff):
        command = shlex.join([sys.executable, "-P", "-m", "agesecrets", "_textconv"])
        driver_args += ["-c", f"diff.age.textconv={command}"]
        child_env[_KEY] = str(key)
        package_root = str(Path(__file__).resolve().parents[1])
        python_path = child_env.get("PYTHONPATH")
        child_env["PYTHONPATH"] = (
            os.pathsep.join([package_root, python_path]) if python_path else package_root
        )
    child_args = ["diff", *args] if diff else args.copy()
    no_color = not color_enabled()
    color_args = ["-c", "color.ui=never", "-c", "color.diff=never"] if no_color else []
    if child_args[:1] == ["diff"] and no_color:
        boundary = child_args.index("--") if "--" in child_args else len(child_args)
        # Override any color flags without adding an option after bare path operands.
        last_color = max(
            (
                i
                for i, arg in enumerate(child_args[:boundary])
                if arg == "--color" or arg.startswith("--color=")
            ),
            default=0,
        )
        child_args.insert(last_color + 1, "--no-color")
    return run_child(
        ["git", *driver_args, *color_args, *child_args],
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
