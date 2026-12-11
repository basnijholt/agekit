"""Compose the smaller adapters into agenix read, write, and session commands."""

import os
import subprocess
import sys
from collections import Counter
from contextlib import suppress
from pathlib import Path
from typing import TYPE_CHECKING

from . import age
from .checks import ciphertext_findings, inspect_file
from .children import editor_command, run_child
from .config import safe_path
from .errors import AgesecretsError, ExitCode
from .files import (
    check_target_conflicts,
    private_file,
    read_regular,
    replace_files,
    require_private_identity,
    require_regular_target,
    write_new_file,
)
from .gitdiff import GitCommand, parse_git, require_git, run_git
from .header import read_header
from .input import read_sources
from .manifest import fingerprints, load_manifest
from .output import CheckFinding, Result, emit_warning
from .recipients import PQ_KINDS, parse_recipient
from .rules import evaluate_rules, select_rules
from .session import KeySession, op_enabled, run_op

if TYPE_CHECKING:
    from argparse import Namespace

    from .config import RepoConfig
    from .manifest import Manifest
    from .rules import Rule


def _preflight(rules: "list[Rule]", config: "RepoConfig") -> None:
    check_target_conflicts(rule.path for rule in rules)
    for rule in rules:
        rule.validate_write(skip_empty=config.skip_empty_recipients)
        if rule.path in {config.identity, config.locked_key, config.recipient}:
            raise AgesecretsError(
                "unsafe_target",
                "Cannot overwrite a configured identity or recipient.",
                ExitCode.USAGE,
            )
        require_regular_target(rule.path)


def _write(items: "list[tuple[Rule, bytes]]", lock: "Manifest") -> None:
    if not items:
        return
    ciphertexts = [
        (rule, age.encrypt_bytes(data, tuple(r.text for r in rule.recipients), armor=rule.armor))
        for rule, data in items
    ]
    updates = {rule.path: data for rule, data in ciphertexts}
    if lock.active:
        updates[lock.path] = lock.updated(ciphertexts)
    replace_files(updates)


def _report(rules: "list[Rule]", *, dry_run: bool) -> Result:
    names = [rule.name for rule in rules]
    return Result(
        {"files": names, "dry_run": dry_run},
        lines=tuple(f"{'Would write' if dry_run else 'Wrote'} {name}" for name in names),
    )


def set_secrets(config: "RepoConfig", args: "Namespace") -> Result:
    """Preflight every target and encrypt public-key-only inputs as one batch."""
    sources = read_sources(args)
    targets = select_rules(evaluate_rules(config), [source.name for source in sources])
    _preflight(targets, config)
    lock = load_manifest(config)
    if not args.dry_run:
        age.require_age()
        _write([(rule, source.read()) for rule, source in zip(targets, sources, strict=True)], lock)
    return _report(targets, dry_run=args.dry_run)


def _recipient_change(rule: "Rule", lock: "Manifest") -> tuple[dict[str, object], str]:
    after = len(rule.recipients)
    entry = lock.entry_for(rule)
    change: dict[str, object] = {"file": rule.name, "after": after}
    if entry is not None and entry.matches_ciphertext(rule.path):
        previous, current = Counter(entry.recipients), Counter(fingerprints(rule))
        added, removed = (current - previous).total(), (previous - current).total()
        change.update(before=len(entry.recipients), added=added, removed=removed)
        summary = (
            f"recipients: +{added} -{removed}"
            if added or removed
            else f"recipients unchanged, {after}"
        )
    else:
        before = None
        with suppress(OSError, ValueError):
            before = len(read_header(rule.path).stanza_types)
        change.update(before=before, added=None, removed=None)
        summary = f"recipients: {before if before is not None else 'unknown'} -> {after}, untracked"
    return change, summary


def _stale_targets(
    targets: "list[Rule]", lock: "Manifest", *, require_pq: bool
) -> "tuple[list[Rule], list[CheckFinding]]":
    stale = []
    warnings = []
    for rule in targets:
        status = inspect_file(rule, lock, require_pq=require_pq).status
        if status == "stale":
            stale.append(rule)
        elif status == "unverified":
            warnings.append(
                CheckFinding(
                    "unverified",
                    "Skipped unverified ciphertext; run agesecrets rekey without --stale-only.",
                    rule.name,
                )
            )
    return stale, warnings


def rekey(config: "RepoConfig", args: "Namespace") -> Result:
    """Decrypt all targets successfully before encrypting or staging any update."""
    rules = evaluate_rules(config)
    selected = select_rules(rules, args.names) if args.names else list(rules.values())
    missing = [rule.name for rule in selected if not rule.path.exists()]
    targets = [rule for rule in selected if rule.path.exists()]
    lock = load_manifest(config)
    warnings = [CheckFinding("missing", "Skipped missing ciphertext.", name) for name in missing]
    if args.stale_only:
        if not lock.exists:
            warnings.append(
                CheckFinding(
                    "no_lockfile", "No lockfile; --stale-only can miss recipient rotations."
                )
            )
        targets, skipped = _stale_targets(targets, lock, require_pq=config.require_pq)
        warnings.extend(skipped)
    _preflight(targets, config)
    changes = [_recipient_change(rule, lock) for rule in targets]
    if targets and not args.dry_run:
        # An explicitly chosen old identity may no longer appear in the new rules.
        # Authenticate every selected ciphertext with it before staging any writes.
        with KeySession(config, rules, allow_retired_identity=True) as session:
            key = session.identity
            _write([(rule, age.decrypt_bytes(rule.path, key)) for rule in targets], lock)
    report = _report(targets, dry_run=args.dry_run)
    return Result(
        report.data | {"missing": missing, "changes": [change for change, _ in changes]},
        tuple(warnings),
        tuple(
            f"{line} ({summary})" for line, (_, summary) in zip(report.lines, changes, strict=True)
        ),
    )


def _edit_diff(cwd: Path, key: Path, updates: "list[tuple[Rule, bytes]]") -> int:
    paths = [os.path.relpath(rule.path, cwd) for rule, _ in updates]
    return run_git(cwd, key, GitCommand([], ["diff", "--", *paths], 1, explicit_color=False))


def _preflight_edit(targets: "list[Rule]", config: "RepoConfig") -> None:
    _preflight(targets, config)
    for finding in ciphertext_findings(targets, require_pq=config.require_pq):
        if finding.code == "non_pq_stanza":
            raise AgesecretsError(
                finding.code,
                f"{finding.file}: {finding.message}",
                ExitCode.CHECK,
                "Use agesecrets rekey to migrate the ciphertext.",
            )


def edit(config: "RepoConfig", args: "Namespace") -> Result:
    """Edit private temporary copies, then atomically replace changed ciphertexts."""
    if not args.dry_run and (config.no_input or not sys.stdin.isatty()):
        raise AgesecretsError(
            "interactive_edit",
            "Edit requires an interactive terminal.",
            ExitCode.AUTH,
            "Use agesecrets set for automation.",
        )
    rules = evaluate_rules(config)
    targets = select_rules(rules, args.names)
    _preflight_edit(targets, config)
    lock = load_manifest(config)
    if args.dry_run:
        return _report(targets, dry_run=True)
    show_diff = sys.stdout.isatty() and not (args.no_diff or args.json)
    if show_diff:
        require_git()
    warnings = []
    updates = []
    with KeySession(config, rules) as session:
        key = session.identity
        originals = [
            (rule, age.decrypt_bytes(rule.path, key) if rule.path.exists() else b"")
            for rule in targets
        ]
        editor, hardened = editor_command()
        if not hardened:
            warning = CheckFinding(
                "editor_unhardened", "Editor may persist plaintext outside the session."
            )
            emit_warning(warning)
            if args.json:
                warnings.append(warning)
        for rule, before in originals:
            with session.temp_dir("edit-") as directory:
                path = Path(directory) / rule.path.stem
                with private_file(path) as stream:
                    stream.write(before)
                status = run_child([*editor, str(path)], config.start, terminal_io=True)
                if status != 0 or not path.is_file() or path.is_symlink():
                    warnings.append(
                        CheckFinding("editor_aborted", "Editor aborted this file.", rule.name)
                    )
                    continue
                after = read_regular(path)
            if after != before:
                updates.append((rule, after))
        _write(updates, lock)
        if updates and show_diff and _edit_diff(config.start, key, updates):
            warnings.append(CheckFinding("diff_failed", "Could not display the decrypted diff."))
    report = _report([rule for rule, _ in updates], dry_run=False)
    return Result(report.data, tuple(warnings), report.lines)


def decrypt(config: "RepoConfig", args: "Namespace") -> int:
    """Write explicit plaintext output after a complete authenticated decryption."""
    rules = evaluate_rules(config)
    (rule,) = select_rules(rules, [args.target])
    output = args.output.absolute() if args.output is not None else None
    unsafe_output = AgesecretsError(
        "unsafe_target", "Output must be a new file outside managed paths.", ExitCode.USAGE
    )
    if output is not None and (
        os.path.lexists(output)
        or output.resolve()
        in {config.identity, config.locked_key, config.recipient, *(r.path for r in rules.values())}
    ):
        raise unsafe_output
    with KeySession(config, rules) as session:
        data = age.decrypt_bytes(rule.path, session.identity)
        if output is None:
            sys.stdout.buffer.write(data)
        else:
            try:
                with session.temp_dir("decrypt") as directory:
                    write_new_file(output, data, staging_dir=Path(directory))
            except FileExistsError:
                raise unsafe_output from None
    return 0


def _op_create(config: "RepoConfig", key: Path) -> None:
    try:
        status, _ = run_op(
            [
                "document",
                "create",
                str(key),
                "--title",
                config.op_document,
                "--file-name",
                f"{config.name}-pq.key",
            ],
            config.op_timeout,
        )
        if status == 0:
            return
    except subprocess.TimeoutExpired:
        pass
    raise AgesecretsError(
        "op_create_failed", "Could not create the 1Password document.", ExitCode.AUTH
    )


def _merge_gitattributes(attributes: bytes) -> bytes:
    lines = attributes.splitlines(keepends=True)
    required = [[b"*.age", b"diff=age"], [b"keys/*.age", b"-diff"]]
    prefix, suffix = lines[: -len(required)], lines[-len(required) :]
    if [line.split() for line in suffix] == required and all(
        line.split() not in required for line in prefix
    ):
        return attributes

    kept = b"".join(line for line in lines if line.split() not in required)
    if kept and not kept.endswith(b"\n"):
        kept += b"\n"
    return kept + b"*.age diff=age\nkeys/*.age -diff\n"


def init(config: "RepoConfig", args: "Namespace") -> Result:
    """Generate or import a PQ key, then commit only its recipient and backup locally."""
    recipient = config.recipient or safe_path(config.root, f"recipients/{config.name}.txt")
    backup = config.locked_key or safe_path(config.root, f"keys/{config.name}-pq.key.age")
    attrs = safe_path(config.root, ".gitattributes")
    paths = (recipient, backup, attrs)
    if len(set(paths)) != len(paths) or config.identity in paths:
        raise AgesecretsError(
            "unsafe_target", "Init outputs must not overlap or replace an identity.", ExitCode.USAGE
        )
    for path in paths:
        require_regular_target(path)
    existing = None
    if args.existing is not None:
        require_private_identity(args.existing)
        existing = args.existing.resolve()
    if existing in paths:
        raise AgesecretsError(
            "invalid_identity", "Provide a separate existing regular identity file.", ExitCode.USAGE
        )
    if not args.yes and (recipient.exists() or backup.exists()):
        raise AgesecretsError(
            "already_initialized",
            "Recipient or locked key already exists; use --yes to replace.",
            ExitCode.USAGE,
        )
    use_op = op_enabled(config)
    names = [str(path.relative_to(config.root)) for path in paths]
    if not args.dry_run:
        age.require_tty(no_input=config.no_input)
        age.require_age()
        with (
            KeySession(config, {}) as session,
            session.temp_dir("init-") as directory,
        ):
            key = existing or (Path(directory) / "key")
            if existing is None:
                age.keygen_pq(key)
            public = age.public_key(key)
            if parse_recipient(public).kind not in PQ_KINDS:
                raise AgesecretsError(
                    "not_pq", "Init requires a post-quantum age identity.", ExitCode.USAGE
                )
            locked = Path(directory) / "backup"
            age.encrypt_passphrase_file(key, locked, no_input=config.no_input)
            attributes = _merge_gitattributes(attrs.read_bytes() if attrs.exists() else b"")
            if use_op:
                _op_create(config, key)
            replace_files(
                {
                    recipient: (public + "\n").encode(),
                    backup: locked.read_bytes(),
                    attrs: attributes,
                }
            )
    action = "Would write" if args.dry_run else "Wrote"
    return Result(
        {"files": names, "dry_run": args.dry_run, "op_document": use_op},
        lines=tuple(f"{action} {name}" for name in names),
    )


def _session_rules(config: "RepoConfig") -> "dict[str, Rule]":
    return {} if config.recipient is not None or config.rules is None else evaluate_rules(config)


def git(config: "RepoConfig", args: "Namespace") -> int:
    """Run Git with one verified identity shared by all text conversions."""
    require_git()
    command = parse_git(args.child, diff=args.command == "diff")
    if not command.uses_textconv:
        return run_git(config.start, None, command)
    with KeySession(config, _session_rules(config)) as session:
        return run_git(config.start, session.identity, command)


def execute(config: "RepoConfig", args: "Namespace") -> int:
    """Pass a verified identity down to a shell or command and clean up on return."""
    command = [os.getenv("SHELL") or "/bin/sh"] if args.command == "shell" else args.child
    with KeySession(config, _session_rules(config)) as session:
        child_env = os.environ | {
            "AGESECRETS_IDENTITY": str(session.identity),
            "AGESECRETS_SESSION": "1",
        }
        return run_child(command, config.start, child_env)
