"""Configuration, repository discovery, and rules-relative path safety."""

import os
import re
import stat
import tomllib
from dataclasses import dataclass
from pathlib import Path, PureWindowsPath
from typing import TYPE_CHECKING

from .errors import AgesecretsError, ExitCode

if TYPE_CHECKING:
    from argparse import Namespace

_USER_ONLY = {"identity", "op_over_ssh", "skip_empty_recipients", "require_pq"}
_MAX_CONFIG_LINKS = 40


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
    require_pq: bool = True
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


def safe_path(base: Path, value: str, *, allow_in_tree_link: bool = False) -> Path:
    """Validate a relative path, optionally allowing its final link to stay in the tree."""
    result = base
    parts = relative_path(value).parts
    for index, part in enumerate(parts):
        result /= part
        if result.is_symlink():
            if allow_in_tree_link and index == len(parts) - 1:
                try:
                    if result.resolve().is_relative_to(base):
                        return result
                except (OSError, RuntimeError):
                    pass
                raise AgesecretsError(
                    "unsafe_path",
                    "Discovered rules must stay inside the repository.",
                    ExitCode.USAGE,
                ) from None
            raise AgesecretsError(
                "unsafe_path", "Repository paths cannot use symlinks.", ExitCode.USAGE
            )
    return result


def _git_root(start: Path) -> Path | None:
    return next((p for p in (start, *start.parents) if (p / ".git").exists()), None)


def is_toml_rules(path: Path | None) -> bool:
    """Identify TOML rules by their file extension."""
    return path is not None and path.suffix.lower() == ".toml"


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
            if p.is_file() or p.is_symlink()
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


def _read_settings(path: Path) -> dict[str, object]:
    try:
        with path.open("rb") as stream:
            return tomllib.load(stream)
    except FileNotFoundError:
        return {}
    except (ValueError, OSError, RecursionError):
        raise AgesecretsError("config", "Cannot read agesecrets config.", ExitCode.USAGE) from None


def _user_config_path() -> Path | None:
    config_home = Path(os.getenv("XDG_CONFIG_HOME") or ".")
    if not config_home.is_absolute():
        try:
            config_home = Path.home() / ".config"
        except RuntimeError:
            return None
    return config_home / "agesecrets/config.toml"


def _trusted_config_path(path: Path) -> Path:
    owners = {os.geteuid(), 0}
    # Validate each link before following it, including intervening directories.
    # Symlink mode bits have no meaning here.
    pending, base, links = list(reversed(path.absolute().parts)), Path(), 0
    while pending and links < _MAX_CONFIG_LINKS:
        part = pending.pop()
        candidate = base / part
        info = candidate.lstat()
        if info.st_uid not in owners:
            break
        if stat.S_ISLNK(info.st_mode):
            pending.extend(reversed(candidate.readlink().parts))
            links += 1
        elif pending:
            if not stat.S_ISDIR(info.st_mode) or (
                info.st_mode & 0o022 and not info.st_mode & stat.S_ISVTX
            ):
                break
            base = base.parent if part == ".." else candidate
        elif stat.S_ISREG(info.st_mode) and not info.st_mode & 0o022:
            return candidate
    raise _unsafe_user_config()


def _user_settings(path: Path | None) -> dict[str, object]:
    if path is None:
        return {}
    try:
        try:
            path.lstat()
        except FileNotFoundError:
            return {}
        return _read_settings(_trusted_config_path(path))
    except OSError:
        raise _unsafe_user_config() from None


def _unsafe_user_config() -> AgesecretsError:
    return AgesecretsError(
        "config",
        "User config or a parent directory has unsafe ownership or permissions.",
        ExitCode.USAGE,
    )


def _rules_paths(
    start: Path, root: Path, override: object, user: object, repo: object
) -> tuple[Path | None, Path | None]:
    """Select a rules file and retain the explicit path for format detection."""
    if (explicit := _text(override)) is not None:
        source = start / explicit
    elif (configured := _text(user)) is not None:
        source = root / configured
    elif (relative := _text(repo)) is not None:
        source = safe_path(root, relative)
    else:
        discovered = _discover_rules(start, root)
        if discovered is None:
            return None, None
        # Keep discovered ciphertexts beside the discovery path, not the symlink target.
        return safe_path(
            root,
            discovered.relative_to(root).as_posix(),
            allow_in_tree_link=True,
        ), None
    if is_toml_rules(source):
        # Like discovery, anchor TOML paths beside the selected file, not its symlink target.
        return _resolve_config_path(source.parent) / source.name, source
    return _resolve_config_path(source), source


def _resolve_config_path(path: Path, *, user_dir: Path | None = None) -> Path:
    try:
        return (user_dir / path.expanduser() if user_dir is not None else path).resolve()
    except (OSError, RuntimeError):
        raise AgesecretsError(
            "config", "Cannot resolve agesecrets config path.", ExitCode.USAGE
        ) from None


def _identity_path(
    explicit: str | None, configured: object, start: Path, user_dir: Path
) -> Path | None:
    value = _text(explicit if explicit is not None else configured)
    if value is None:
        return None
    if explicit is not None:
        return _resolve_config_path(start / value)
    return _resolve_config_path(Path(value), user_dir=user_dir)


def load_config(args: "Namespace") -> RepoConfig:
    """Apply CLI, environment, user config, repo config, then discovery and defaults."""
    start = _resolve_config_path(
        Path(getattr(args, "repo", None) or os.getenv("AGESECRETS_REPO") or Path.cwd())
    )
    if not start.is_dir():
        raise AgesecretsError("config", "Repository directory does not exist.", ExitCode.USAGE)
    root = _git_root(start) or start
    repo = _read_settings(safe_path(root, ".agesecrets.toml"))
    if _USER_ONLY & repo.keys():
        raise AgesecretsError(
            "config",
            "Set identity, op_over_ssh, skip_empty_recipients, and require_pq outside repo config.",
            ExitCode.USAGE,
        )
    user_path = _user_config_path()
    user = _user_settings(user_path)
    settings = repo | user

    def option(key: str, *, default: object = None) -> object:
        value = os.getenv(f"AGESECRETS_{key.upper()}")
        return getattr(args, key, settings.get(key, default) if value is None else value)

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
    except (OverflowError, TypeError, ValueError):
        raise AgesecretsError(
            "config", "op_timeout must be a positive number.", ExitCode.USAGE
        ) from None
    name, recipient, locked = _personal(root, _text(option("name")))
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]*", name):
        raise AgesecretsError("config", "Invalid personal key name.", ExitCode.USAGE)
    explicit_identity = getattr(args, "identity", None) or os.getenv("AGESECRETS_IDENTITY")
    rules, rules_source = _rules_paths(
        start,
        root,
        getattr(args, "rules", None) or os.getenv("AGENIX_RULES") or os.getenv("AGESECRETS_RULES"),
        user.get("rules"),
        repo.get("rules"),
    )
    document = _text(option("op_document", default="age-pq-key")) or "age-pq-key"
    if document.startswith("-"):
        raise AgesecretsError("config", "op_document cannot start with '-'.", ExitCode.USAGE)
    return RepoConfig(
        start=start,
        root=root,
        rules=rules,
        rules_source=rules_source,
        recipient=personal_path("recipient", recipient),
        locked_key=personal_path("locked_key", locked),
        identity=_identity_path(
            explicit_identity, user.get("identity"), start, user_path.parent if user_path else start
        ),
        name=name,
        op_document=document,
        op_timeout=timeout,
        op_over_ssh=_boolean(option("op_over_ssh", default=False)),
        no_op=_boolean(option("no_op", default=False)),
        no_input=_boolean(option("no_input", default=False)),
        write_lock=_boolean(option("write_lock", default=False))
        or _boolean(option("lockfile", default=False)),
        skip_empty_recipients=_boolean(option("skip_empty_recipients", default=False)),
        require_pq=_boolean(option("require_pq", default=True)),
    )
