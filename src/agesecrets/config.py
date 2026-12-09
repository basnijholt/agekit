"""Configuration, repository discovery, and rules-relative path safety."""

import os
import re
import tomllib
from dataclasses import dataclass
from pathlib import Path, PureWindowsPath
from typing import TYPE_CHECKING

from .errors import AgesecretsError, ExitCode

if TYPE_CHECKING:
    from argparse import Namespace


@dataclass(frozen=True, slots=True)
class RepoConfig:
    """Resolved settings for a single invocation."""

    start: Path
    root: Path
    rules: Path | None
    recipient: Path | None = None
    locked_key: Path | None = None
    identity: Path | None = None
    name: str = "personal"
    op_document: str = "age-pq-key"
    op_timeout: float = 30
    op_over_ssh: bool = False
    no_op: bool = False
    no_input: bool = False
    write_lock: bool = False
    skip_empty_recipients: bool = False
    rules_source: Path | None = None  # Explicit filename before resolving symlinks.

    @property
    def selected_rules(self) -> Path | None:
        """Return the selected rules path before following symlinks."""
        return self.rules_source or self.rules


def relative_path(value: str) -> Path:
    """Parse a portable, rules-relative path without consulting the filesystem."""
    relative = Path(value)
    if (
        not relative.parts
        or relative.is_absolute()
        or PureWindowsPath(value).drive
        or ".." in relative.parts
        or not value.isprintable()
        or "\\" in value
    ):
        raise AgesecretsError(
            "unsafe_path", "Expected a safe relative repository path.", ExitCode.USAGE
        )
    return relative


def safe_path(base: Path, value: str) -> Path:
    """Resolve a relative path without traversing symlinks or parent directories."""
    result = base
    for part in relative_path(value).parts:
        result /= part
        if result.is_symlink():
            raise AgesecretsError(
                "unsafe_path", "Repository paths cannot use symlinks.", ExitCode.USAGE
            )
    return result


def _git_root(start: Path) -> Path | None:
    return next((p for p in (start, *start.parents) if (p / ".git").exists()), None)


def is_toml_rules(path: Path | None) -> bool:
    """Identify TOML rules by their file extension."""
    return path is not None and path.suffix.lower() == ".toml"


def _rules_paths(
    start: Path, root: Path, override: object, configured: object
) -> tuple[Path | None, Path | None]:
    """Select a rules file and retain the explicit path for format detection."""
    explicit = _text(override)
    if explicit is not None:
        source = start / explicit
    elif (configured_path := _text(configured)) is not None:
        source = root / configured_path
    else:
        return _discover_rules(start, root), None
    if is_toml_rules(source):
        # Like discovery, anchor TOML paths beside the selected file, not its symlink target.
        return source.parent.resolve() / source.name, source
    return source.resolve(), source


def _discover_rules(start: Path, root: Path) -> Path | None:
    ancestors = start.relative_to(root).parts
    return next(
        (
            p
            for p in (
                start / "agenix-rules.nix",
                start / "secrets.nix",
                *((start.parents[i] / "agenix-rules.nix") for i in range(len(ancestors))),
                root / "secrets.nix",
                start / "secrets.toml",
                root / "secrets.toml",
            )
            if p.is_file()
        ),
        None,
    )


def _personal(root: Path, name: str | None) -> tuple[str, Path | None, Path | None]:
    pairs: list[tuple[str, Path, Path]] = []
    for key in safe_path(root, "keys").glob("*.key.age"):
        stem = key.name.removesuffix(".key.age")
        for candidate in {stem, stem.removesuffix("-pq")}:
            if name is not None and name != candidate:
                continue
            recipient = safe_path(root, f"recipients/{candidate}.txt")
            if recipient.is_file() and key.is_file():
                pairs.append((candidate, recipient, safe_path(root, f"keys/{key.name}")))
    return pairs[0] if len(pairs) == 1 else (name or "personal", None, None)


def _text(value: object) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str) or not value or not value.isprintable():
        raise AgesecretsError("config", "Expected a nonempty text setting.", ExitCode.USAGE)
    return value


def _boolean(value: object) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        if value.lower() in {"1", "true", "yes", "on"}:
            return True
        if value.lower() in {"0", "false", "no", "off", ""}:
            return False
    raise AgesecretsError("config", "Expected a boolean setting.", ExitCode.USAGE)


def load_config(args: "Namespace") -> RepoConfig:
    """Apply CLI, environment, TOML, and discovery in that order."""
    start = Path(
        getattr(args, "repo", None) or os.getenv("AGESECRETS_REPO") or Path.cwd()
    ).resolve()
    if not start.is_dir():
        raise AgesecretsError("config", "Repository directory does not exist.", ExitCode.USAGE)
    root = _git_root(start) or start
    settings = safe_path(root, ".agesecrets.toml")
    try:
        raw = tomllib.loads(settings.read_text(encoding="utf-8")) if settings.exists() else {}
    except (ValueError, OSError):
        raise AgesecretsError("config", "Cannot read .agesecrets.toml.", ExitCode.USAGE) from None

    def option(key: str, *, default: object = None) -> object:
        value = os.getenv(f"AGESECRETS_{key.upper()}")
        return getattr(args, key, raw.get(key, default) if value is None else value)

    def personal_path(key: str, fallback: Path | None) -> Path | None:
        value = _text(option(key))
        return safe_path(root, value) if value is not None else fallback

    try:
        timeout_value = option("op_timeout", default=30)
        if not isinstance(timeout_value, (int, float, str)) or isinstance(timeout_value, bool):
            raise ValueError
        timeout = float(timeout_value)
        if not 0 < timeout < float("inf"):
            raise ValueError
    except (TypeError, ValueError):
        raise AgesecretsError(
            "config", "op_timeout must be a positive number.", ExitCode.USAGE
        ) from None
    name, recipient, locked = _personal(root, _text(option("name")))
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]*", name):
        raise AgesecretsError("config", "Invalid personal key name.", ExitCode.USAGE)
    cli_identity = getattr(args, "identity", None) or os.getenv("AGESECRETS_IDENTITY")
    identity = _text(cli_identity if cli_identity is not None else raw.get("identity"))
    rules, rules_source = _rules_paths(
        start,
        root,
        getattr(args, "rules", None)
        or os.getenv("AGENIX_RULES")
        or os.getenv("RULES")
        or os.getenv("AGESECRETS_RULES"),
        raw.get("rules"),
    )
    return RepoConfig(
        start=start,
        root=root,
        rules=rules,
        rules_source=rules_source,
        recipient=personal_path("recipient", recipient),
        locked_key=personal_path("locked_key", locked),
        identity=((start if cli_identity is not None else root) / identity).resolve()
        if identity
        else None,
        name=name,
        op_document=_text(option("op_document", default="age-pq-key")) or "age-pq-key",
        op_timeout=timeout,
        op_over_ssh=_boolean(option("op_over_ssh", default=False)),
        no_op=_boolean(option("no_op", default=False)),
        no_input=_boolean(option("no_input", default=False)),
        write_lock=_boolean(option("write_lock", default=False))
        or _boolean(option("lockfile", default=False)),
        skip_empty_recipients=_boolean(option("skip_empty_recipients", default=False)),
    )
