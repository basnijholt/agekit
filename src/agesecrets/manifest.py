"""The optional ciphertext-only drift manifest."""

import hashlib
import json
import re
from dataclasses import asdict, dataclass
from typing import TYPE_CHECKING

from .config import safe_path
from .errors import AgesecretsError, ExitCode
from .files import require_regular_target

if TYPE_CHECKING:
    from pathlib import Path

    from .config import RepoConfig
    from .rules import Rule


@dataclass(frozen=True, slots=True)
class LockEntry:
    """A ciphertext digest, encryption shape, and public recipient fingerprints."""

    ciphertext_sha256: str
    armor: bool
    recipients: tuple[str, ...]

    def matches_ciphertext(self, path: "Path") -> bool:
        """Check that this entry describes the current on-disk bytes."""
        return self.ciphertext_sha256 == _ciphertext_digest(path)


@dataclass(frozen=True, slots=True)
class Manifest:
    """An enabled or disabled manifest snapshot for the current invocation."""

    path: "Path"
    active: bool
    exists: bool
    entries: dict[str, LockEntry]

    def _key(self, rule: "Rule") -> str:
        return rule.path.relative_to(self.path.parent).as_posix()

    def entry_for(self, rule: "Rule") -> LockEntry | None:
        """Look up the canonical repository-relative ciphertext path."""
        return self.entries.get(self._key(rule)) if self.active else None

    def updated(self, ciphertexts: "list[tuple[Rule, bytes]]") -> bytes:
        """Serialize an update from freshly staged ciphertext, never plaintext."""
        entries = self.entries | {
            self._key(rule): LockEntry(
                hashlib.sha256(data).hexdigest(), rule.armor, fingerprints(rule)
            )
            for rule, data in ciphertexts
        }
        payload = {"version": 1, "files": {name: asdict(entry) for name, entry in entries.items()}}
        return (json.dumps(payload, sort_keys=True, indent=2) + "\n").encode()


def fingerprints(rule: "Rule") -> tuple[str, ...]:
    """Calculate order-independent fingerprints of normalized public recipients."""
    return tuple(sorted(hashlib.sha256(r.text.encode()).hexdigest()[:16] for r in rule.recipients))


def _ciphertext_digest(path: "Path") -> str:
    """Hash an on-disk ciphertext without loading it all into memory."""
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def _entry(value: object) -> LockEntry:
    if not isinstance(value, dict):
        raise ValueError
    digest = value.get("ciphertext_sha256")
    armor = value.get("armor")
    recipients = value.get("recipients")
    if (
        not isinstance(digest, str)
        or not re.fullmatch(r"[a-f0-9]{64}", digest)
        or not isinstance(armor, bool)
        or not isinstance(recipients, list)
        or any(not isinstance(r, str) or not re.fullmatch(r"[a-f0-9]{16}", r) for r in recipients)
    ):
        raise ValueError
    return LockEntry(digest, armor, tuple(sorted(recipients)))


def _manifest_path(repo_root: "Path") -> "Path":
    """Locate the shared repository-root lockfile for all rule sets."""
    path = safe_path(repo_root, "agesecrets.lock.json")
    require_regular_target(path)
    return path


def load_manifest(config: "RepoConfig") -> Manifest:
    """Load an existing manifest or determine if writes must create one."""
    path = _manifest_path(config.root)
    exists = path.exists()
    active = exists or config.write_lock
    if active and config.rules is not None and not config.rules.parent.is_relative_to(config.root):
        raise AgesecretsError(
            "lockfile_scope", "The lockfile requires rules inside the repository.", ExitCode.USAGE
        )
    if not exists:
        return Manifest(path, active=active, exists=False, entries={})
    try:
        raw = json.loads(path.read_bytes())
        if not isinstance(raw, dict) or type(raw.get("version")) is not int or raw["version"] != 1:
            raise ValueError
        files = raw.get("files")
        if not isinstance(files, dict):
            raise ValueError
        for name in files:
            safe_path(config.root, name)
        entries = {name: _entry(value) for name, value in files.items()}
    except (OSError, ValueError):
        raise AgesecretsError(
            "invalid_lockfile", "Cannot read agesecrets.lock.json version 1.", ExitCode.USAGE
        ) from None
    return Manifest(path, active=True, exists=True, entries=entries)
