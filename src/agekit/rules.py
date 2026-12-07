"""Evaluate agenix rules once and validate paths and recipients."""

import json
import shutil
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING

from .config import relative_path, safe_path
from .errors import AgekitError, ExitCode
from .recipients import Recipient, parse_recipient

if TYPE_CHECKING:
    from .config import RepoConfig

_EXPRESSION = (
    "{ rulesFile }: builtins.mapAttrs "
    "(_: r: { publicKeys = r.publicKeys or null; armor = r.armor or false; }) (import rulesFile)"
)


@dataclass(frozen=True, slots=True)
class Rule:
    """A ciphertext path and the validated public inputs that govern writes."""

    name: str
    path: Path
    recipients: tuple[Recipient, ...]
    armor: bool = False
    issues: tuple[str, ...] = ()

    def validate_write(self, *, skip_empty: bool) -> None:
        """Refuse writes with invalid recipients or unacknowledged empty entries."""
        if not self.recipients or any(
            not skip_empty or i != "empty_recipient" for i in self.issues
        ):
            raise AgekitError(
                "invalid_recipients",
                "A target rule has empty or invalid recipients.",
                ExitCode.CHECK,
                "Inspect agekit status; --skip-empty-recipients only skips blank entries.",
            )


def _rule(base: Path, name: str, value: object) -> Rule:
    path = safe_path(base, name)
    if path.suffix != ".age" or name != path.relative_to(base).as_posix():
        raise AgekitError("invalid_rule", "Rules must use canonical .age paths.", ExitCode.USAGE)
    if not isinstance(value, dict):
        raise AgekitError("invalid_rule", "Malformed rule definition.", ExitCode.USAGE)
    keys = value.get("publicKeys")
    armor = value.get("armor", False)
    if not isinstance(armor, bool):
        raise AgekitError("invalid_rule", "Rule armor must be boolean.", ExitCode.USAGE)
    recipients, issues = _recipients(keys)
    return Rule(name, path, recipients, armor, issues)


def _recipients(keys: object) -> tuple[tuple[Recipient, ...], tuple[str, ...]]:
    if not isinstance(keys, list):
        return (), ("invalid_recipients",)
    if not keys:
        return (), ("empty_recipient",)
    issues: set[str] = set()
    recipients: dict[str, Recipient] = {}
    for key in keys:
        if isinstance(key, str) and not key.strip():
            issues.add("empty_recipient")
            continue
        try:
            if not isinstance(key, str):
                raise ValueError
            recipient = parse_recipient(key)
        except ValueError:
            issues.add("invalid_recipient")
            continue
        if recipient.text in recipients:
            issues.add("duplicate_recipient")
        recipients[recipient.text] = recipient
    kinds = {recipient.kind for recipient in recipients.values()}
    if "mlkem768x25519" in kinds and len(kinds) > 1:
        issues.add("mixed_recipients")
    return tuple(recipients.values()), tuple(sorted(issues))


def nix_command() -> list[str]:
    """Select the classic evaluator, falling back only when it is absent."""
    if shutil.which("nix-instantiate"):
        return ["nix-instantiate", "--eval", "--strict", "--json"]
    if shutil.which("nix"):
        return ["nix", "--extra-experimental-features", "nix-command", "eval", "--json", "--impure"]
    raise AgekitError("missing_nix", "Install nix-instantiate or nix.", ExitCode.DEPENDENCY)


def evaluate_rules(config: "RepoConfig") -> dict[str, Rule]:
    """Run exactly one Nix evaluation and validate the resulting rule map."""
    rules = config.rules
    if rules is None or not rules.is_file():
        raise AgekitError(
            "missing_rules", "No rules file found.", ExitCode.USAGE, "Use --rules PATH."
        )
    command = nix_command()
    args = ["--argstr", "rulesFile", str(rules), "--expr", _EXPRESSION]
    if command[0] == "nix":
        # nix eval needs attribute selection to auto-call the function with --argstr.
        args[-1] = "{ rulesFile }: { result = (" + _EXPRESSION + ") { inherit rulesFile; }; }"
        args.append("result")
    result = subprocess.run(  # noqa: S603
        [*command, *args],
        cwd=rules.parent,
        capture_output=True,
        stdin=subprocess.DEVNULL,
        start_new_session=True,
        check=False,
    )
    try:
        if result.returncode:
            raise ValueError
        raw = json.loads(result.stdout)
        if not isinstance(raw, dict):
            raise ValueError
    except ValueError:
        raise AgekitError(
            "rules_eval", "Failed to evaluate agenix rules.", ExitCode.USAGE
        ) from None
    return {name: _rule(rules.parent, name, value) for name, value in raw.items()}


def select_rules(rules: dict[str, Rule], names: list[str]) -> list[Rule]:
    """Resolve exact names, conventional paths, or unambiguous suffixes."""
    selected: dict[str, Rule] = {}
    for target in names:
        # Resolve only against evaluated rules, not names found in the caller's cwd.
        name = relative_path(target).as_posix()
        suffix = name if name.endswith(".age") else f"{name}.age"
        exact = rules.get(name) or rules.get(suffix) or rules.get(f"secrets/{suffix}")
        matches = (
            [exact] if exact else [r for path, r in rules.items() if path.endswith(f"/{suffix}")]
        )
        if len(matches) != 1 or matches[0].name in selected:
            raise AgekitError(
                "invalid_target", "Unknown, ambiguous, or duplicate rule target.", ExitCode.USAGE
            )
        selected[matches[0].name] = matches[0]
    return list(selected.values())
