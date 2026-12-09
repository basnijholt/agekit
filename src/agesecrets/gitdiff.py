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


def run_git(cwd: Path, key: Path, args: list[str], *, diff: bool = False) -> int:
    """Run Git with an ephemeral textconv and an unconditional cache override."""
    require_git()
    if not diff:
        _validate_options(args)
    command = shlex.join([sys.executable, "-m", "agesecrets", "_textconv"])
    child_env = os.environ | {_KEY: str(key)}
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
        [
            "git",
            "-c",
            "diff.age.cachetextconv=false",
            "-c",
            f"diff.age.textconv={command}",
            *color_args,
            *child_args,
        ],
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
