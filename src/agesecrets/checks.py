"""Public inspection, authenticated verification, and environment diagnostics."""

import os
import shutil
import subprocess
from collections import Counter
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import TYPE_CHECKING

from . import age
from .config import safe_path
from .errors import AgesecretsError, ExitCode
from .gitdiff import require_git
from .header import read_header
from .manifest import fingerprints, load_manifest
from .output import CheckFinding, Result
from .recipients import PQ_KINDS, parse_recipient
from .rules import evaluate_rules, is_toml_rules, nix_command
from .session import KeySession, op_skipped_for_ssh

if TYPE_CHECKING:
    from .config import RepoConfig
    from .manifest import Manifest
    from .rules import Rule

_ISSUES = {
    "empty_recipient": "Rule contains an empty recipient.",
    "invalid_recipient": "Rule contains a malformed recipient.",
    "invalid_recipients": "Rule must provide a list of recipients.",
    "duplicate_recipient": "Rule repeats a recipient.",
    "mixed_recipients": "Rule mixes post-quantum and classic recipients.",
    "non_pq_recipient": "Rule contains a non-post-quantum recipient.",
}
_STANZA_KIND = {
    "mlkem768x25519": "age1pq",
    "X25519": "age1",
    "mlkem768p256tag": "age1tagpq",
    "mlkem768p256tagv2": "age1tagpq",
    "p256tag": "age1tag",
    "p256tagv2": "age1tag",
    "ssh-ed25519": "ssh-ed25519",
    "ssh-rsa": "ssh-rsa",
    "scrypt": "scrypt",
}
_HEADER_FINDINGS = {
    "invalid_header": "Managed ciphertext has an invalid age header.",
    "non_pq_stanza": "Managed ciphertext has non-post-quantum recipient stanzas.",
}


@dataclass(frozen=True, slots=True)
class FileStatus:
    """Public inspection result for one rules-relative file."""

    name: str
    status: str
    reason: str | None = None


def _header_issue(rule: "Rule", *, require_pq: bool, check_shape: bool) -> str | None:
    try:
        if not rule.path.is_file():
            raise ValueError
        header = read_header(rule.path)
    except (OSError, ValueError):
        return "invalid_header"
    kinds = tuple(_STANZA_KIND.get(kind, "plugin") for kind in header.stanza_types)
    if check_shape:
        actual = Counter(kinds)
        expected = Counter(r.kind for r in rule.recipients)
        tags = Counter((r.kind, r.tag) for r in rule.recipients if r.tag is not None)
        if header.armor != rule.armor or actual != expected or Counter(header.ssh_tags) != tags:
            return "shape_mismatch"
    if require_pq and (not kinds or not PQ_KINDS.issuperset(kinds)):
        return "non_pq_stanza"
    return None


def inspect_file(rule: "Rule", lock: "Manifest", *, require_pq: bool = True) -> FileStatus:
    """Classify a file by its observable shape and optional manifest entry."""
    if not rule.path.exists():
        return FileStatus(rule.name, "missing")
    if issue := _header_issue(rule, require_pq=require_pq, check_shape=True):
        return FileStatus(rule.name, "stale", issue)
    return _lock_status(rule, lock)


def _lock_status(rule: "Rule", lock: "Manifest") -> FileStatus:
    if not lock.active:
        return FileStatus(rule.name, "shape_ok", "anonymous_recipients")
    entry = lock.entry_for(rule)
    if entry is None:
        return FileStatus(rule.name, "unverified", "no_lock_entry")
    if not entry.matches_ciphertext(rule.path):
        return FileStatus(rule.name, "unverified", "ciphertext_changed")
    if entry.armor != rule.armor or entry.recipients != fingerprints(rule):
        return FileStatus(rule.name, "stale", "lock_metadata_mismatch")
    return FileStatus(rule.name, "ok")


def _orphans(base: "Path", rules: "dict[str, Rule]", backup: "Path | None") -> list[FileStatus]:
    orphans = []
    for directory, dirs, files in os.walk(base):
        dirs[:] = [d for d in dirs if d != ".git"]
        for name in files:
            path = Path(directory) / name
            relative = path.relative_to(base)
            if (
                path.suffix == ".age"
                and path != backup
                and path.is_file()
                and not path.is_symlink()
                and relative.parent.as_posix() != "keys"
                and relative.as_posix().isprintable()
                and relative.as_posix() not in rules
            ):
                orphans.append(FileStatus(relative.as_posix(), "orphan"))
    return sorted(orphans, key=lambda status: status.name)


def _rule_findings(rules: "dict[str, Rule]") -> list[CheckFinding]:
    return [
        CheckFinding(issue, _ISSUES[issue], rule.name)
        for rule in rules.values()
        for issue in rule.issues
    ]


def inspect_repo(config: "RepoConfig", *, strict: bool, decrypt: bool) -> Result:
    """Inspect the rules and optionally authenticate each existing ciphertext."""
    rules = evaluate_rules(config)
    lock = load_manifest(config)
    assert config.rules is not None  # noqa: S101
    files = [inspect_file(rule, lock, require_pq=config.require_pq) for rule in rules.values()]
    files.extend(_orphans(config.rules.parent, rules, config.locked_key))
    warnings = _rule_findings(rules)
    failure = bool(warnings) or any(s.status in {"missing", "stale"} for s in files)
    if strict:
        failure |= any(s.status in {"orphan", "unverified"} for s in files)
    error = None
    if decrypt:
        existing = [rule for rule in rules.values() if rule.path.is_file()]
        if existing:
            try:
                with KeySession(config, rules) as session:
                    key = session.identity
                    for rule in existing:
                        if not age.verify_decrypt(rule.path, key):
                            warnings.append(
                                CheckFinding(
                                    "undecryptable", "Could not authenticate ciphertext.", rule.name
                                )
                            )
                            failure = True
            except AgesecretsError as exc:
                error = exc
    if error is None and (decrypt or strict) and failure:
        error = AgesecretsError(
            "check_failed", "Repository did not pass verification.", ExitCode.CHECK
        )
    lines = [f"{s.status:10} {s.name}" for s in files]
    if any(s.status == "shape_ok" for s in files):
        lines.append("shape_ok checks shape only; age recipients can be anonymous.")
    return Result(
        {"files": [asdict(s) for s in files], "lockfile_active": lock.active},
        tuple(warnings),
        tuple(lines),
        error,
    )


def _attribute_findings(config: "RepoConfig", rules: "dict[str, Rule]") -> list[CheckFinding]:
    paths: dict[bytes, str | None] = {
        os.fsencode(os.path.relpath(rule.path, config.root)): rule.name for rule in rules.values()
    }
    if not paths:
        paths = {b"agesecrets-doctor.age": None}  # Check for a default driver in an empty repo.
    result = subprocess.run(
        ["git", "check-attr", "-z", "--stdin", "diff"],  # noqa: S607
        cwd=config.root,
        input=b"".join(path + b"\0" for path in paths),
        capture_output=True,
        check=False,
    )
    if result.returncode:
        return [CheckFinding("gitattributes", "Could not check effective Git diff attributes.")]
    fields = result.stdout.split(b"\0")
    enabled = {
        path
        for path, attr, value in zip(fields[::3], fields[1::3], fields[2::3], strict=False)
        if attr == b"diff" and value == b"age"
    }
    return [
        CheckFinding("gitattributes", "Expected the effective Git diff attribute to be age.", name)
        for path, name in paths.items()
        if path not in enabled
    ]


def _git_findings(config: "RepoConfig", rules: "dict[str, Rule]") -> list[CheckFinding]:
    warnings = _attribute_findings(config, rules)
    result = subprocess.run(
        ["git", "config", "--type=bool", "--get", "diff.age.cachetextconv"],  # noqa: S607
        cwd=config.root,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        check=False,
    )
    if result.returncode not in {0, 1} or result.stdout.strip() == b"true":
        warnings.append(
            CheckFinding(
                "cachetextconv",
                "Disable diff.age.cachetextconv; it can store plaintext in Git notes.",
            )
        )
    return warnings


def _recipient_findings(config: "RepoConfig") -> list[CheckFinding]:
    warnings = []
    kinds = set()
    paths = {
        p for p in safe_path(config.root, "recipients").rglob("*") if p.is_file() or p.is_symlink()
    }
    if config.recipient is not None:
        paths.add(config.recipient)
    for path in sorted(paths):
        name = path.relative_to(config.root).as_posix()
        try:
            resolved = safe_path(config.root, name)
            if not resolved.is_file():
                raise ValueError
            value = resolved.read_text(encoding="utf-8")
            if not value.strip():
                warnings.append(CheckFinding("empty_recipient", "Recipient file is empty.", name))
                continue
            kind = parse_recipient(value).kind
            kinds.add(kind)
            if config.require_pq and kind not in PQ_KINDS:
                warnings.append(
                    CheckFinding("non_pq_recipient", "Recipient file is not post-quantum.", name)
                )
        except (AgesecretsError, OSError, ValueError):
            warnings.append(
                CheckFinding(
                    "invalid_recipient",
                    "Recipient file is not valid.",
                    name if name.isprintable() else None,
                )
            )
    if kinds & PQ_KINDS and kinds - PQ_KINDS:
        warnings.append(
            CheckFinding("mixed_recipients", "Recipient files mix post-quantum and classic keys.")
        )
    return warnings


def _backup_findings(config: "RepoConfig") -> list[CheckFinding]:
    findings: list[CheckFinding] = []
    backups = set(safe_path(config.root, "keys").glob("*.key.age"))
    if config.locked_key is not None:
        backups.add(config.locked_key)
    for path in sorted(backups):
        try:
            safe_path(config.root, path.relative_to(config.root).as_posix())
            if not path.is_file() or read_header(path).stanza_types != ("scrypt",):
                raise ValueError
        except (AgesecretsError, OSError, ValueError):
            findings.append(
                CheckFinding("invalid_backup", "Locked key is not a valid passphrase backup.")
            )
    return findings


def _ciphertext_findings(rules: "dict[str, Rule]", *, require_pq: bool) -> list[CheckFinding]:
    if not require_pq:
        return []
    return [
        CheckFinding(issue, _HEADER_FINDINGS[issue], rule.name)
        for rule in rules.values()
        if rule.path.exists() and (issue := _header_issue(rule, require_pq=True, check_shape=False))
    ]


def _lockfile_findings(config: "RepoConfig") -> tuple[list[CheckFinding], list[CheckFinding]]:
    if config.rules is None:
        return [], []
    try:
        if load_manifest(config).exists:
            return [], []
    except AgesecretsError as exc:
        return [CheckFinding(exc.code, exc.message, "agesecrets.lock.json")], []
    return [], [
        CheckFinding("no_lockfile", "No lockfile; same-count recipient changes can go unseen.")
    ]


def doctor(config: "RepoConfig") -> Result:
    """Check dependencies, Git settings, rules, recipients and ciphertext headers."""
    errors = []
    has_rules = config.rules is not None and config.rules.is_file()
    needs_nix = has_rules and not is_toml_rules(config.selected_rules)
    tools: dict[str, bool] = {"op": shutil.which("op") is not None}
    for name, probe in (("age", age.require_age), ("nix", nix_command), ("git", require_git)):
        try:
            probe()
            tools[name] = True
        except AgesecretsError as exc:
            if name != "nix" or needs_nix:
                errors.append(CheckFinding(exc.code, exc.message))
            tools[name] = False
    rules = {}
    if not needs_nix or tools["nix"]:
        try:
            rules = evaluate_rules(config)
            errors.extend(_rule_findings(rules))
        except AgesecretsError as exc:
            errors.append(CheckFinding(exc.code, exc.message))
    errors.extend(_ciphertext_findings(rules, require_pq=config.require_pq))
    if tools["git"]:
        errors.extend(_git_findings(config, rules))
    errors.extend(_recipient_findings(config))
    errors.extend(_backup_findings(config))
    lock_errors, lock_warnings = _lockfile_findings(config)
    errors.extend(lock_errors)
    warnings = errors.copy()
    if not tools["op"]:
        warnings.append(CheckFinding("optional_op", "1Password CLI is not installed (optional)."))
    elif not config.no_op and op_skipped_for_ssh(config):
        warnings.append(
            CheckFinding(
                "op_skipped_ssh",
                "1Password CLI is skipped in an SSH session (use --op-over-ssh to allow).",
            )
        )
    warnings.extend(lock_warnings)
    exit_code = (
        ExitCode.DEPENDENCY
        if not tools["age"] or not tools["git"] or (needs_nix and not tools["nix"])
        else ExitCode.CHECK
    )
    error = (
        AgesecretsError("doctor_failed", "Environment did not pass diagnostics.", exit_code)
        if errors
        else None
    )
    return Result(
        {"tools": tools}, tuple(warnings), () if error else ("Environment checks passed.",), error
    )
