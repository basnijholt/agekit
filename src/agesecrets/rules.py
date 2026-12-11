"""Load Nix or TOML rules and validate paths and recipients."""

import json
import os
import shutil
import subprocess
import tomllib
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, TypeAlias

from . import files
from .config import is_toml_rules, relative_path, safe_path
from .errors import AgesecretsError, ExitCode
from .recipients import PQ_KINDS, Recipient, parse_recipient

if TYPE_CHECKING:
    from .config import RepoConfig

__all__ = ["Rule", "evaluate_rules", "is_toml_rules", "nix_command", "select_rules"]

_EXPRESSION = (
    "{ rulesFile }: builtins.mapAttrs "
    "(_: r: { publicKeys = r.publicKeys or null; armor = r.armor or false; }) (import rulesFile)"
)
_MAX_GROUP_VISITS = 2
_NIX_RESTRICTIONS = [
    "--store",
    "dummy://",
    "--option",
    "restrict-eval",
    "true",
    "--option",
    "allow-import-from-derivation",
    "false",
    "--option",
    "allowed-uris",
    "",
    "--option",
    "flake-registry",
    "",
    "--option",
    "accept-flake-config",
    "false",
    "--option",
    "allow-unsafe-native-code-during-evaluation",
    "false",
    "--option",
    "extra-experimental-features",
    "",
]
_NIX_BLOCKED_DIRS = (
    "NIX_CACHE_HOME",
    "NIX_CONFIG_HOME",
    "NIX_DATA_HOME",
    "NIX_STATE_HOME",
    "HOME",
    "XDG_CACHE_HOME",
    "XDG_CONFIG_HOME",
    "XDG_CONFIG_DIRS",
    "XDG_DATA_HOME",
    "XDG_STATE_HOME",
)
_TomlTree: TypeAlias = tuple["str | _TomlTree", ...]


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
        if self.issues == ("non_pq_recipient",):
            raise AgesecretsError(
                "non_pq_recipient",
                "A target rule contains a non-post-quantum recipient.",
                ExitCode.CHECK,
                "Use --no-require-pq to allow classical-only rules.",
            )
        if not self.recipients or any(
            not skip_empty or i != "empty_recipient" for i in self.issues
        ):
            raise AgesecretsError(
                "invalid_recipients",
                "A target rule has empty or invalid recipients.",
                ExitCode.CHECK,
                "Inspect agesecrets status; --skip-empty-recipients only skips blank entries.",
            )


def _rule(base: Path, name: str, value: object, *, require_pq: bool) -> Rule:
    path = safe_path(base, name)
    if path.suffix != ".age" or name != path.relative_to(base).as_posix():
        raise AgesecretsError(
            "invalid_rule", "Rules must use canonical .age paths.", ExitCode.USAGE
        )
    if not isinstance(value, dict):
        raise AgesecretsError("invalid_rule", "Malformed rule definition.", ExitCode.USAGE)
    keys = value.get("publicKeys")
    armor = value.get("armor", False)
    if not isinstance(armor, bool):
        raise AgesecretsError("invalid_rule", "Rule armor must be boolean.", ExitCode.USAGE)
    recipients, issues = _recipients(keys, require_pq=require_pq)
    return Rule(name, path, recipients, armor, issues)


def _recipients(keys: object, *, require_pq: bool) -> tuple[tuple[Recipient, ...], tuple[str, ...]]:
    # Nix supplies a JSON list; TOML streams leaves from the validated group graph.
    if not isinstance(keys, (list, Iterator)):
        return (), ("invalid_recipients",)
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
    if not recipients and not issues:
        issues.add("empty_recipient")
    kinds = {recipient.kind for recipient in recipients.values()}
    non_pq = kinds - PQ_KINDS
    if non_pq and kinds & PQ_KINDS:
        issues.add("mixed_recipients")
    if non_pq and require_pq:
        issues.add("non_pq_recipient")
    return tuple(recipients.values()), tuple(sorted(issues))


def _invalid_rule(message: str) -> AgesecretsError:
    return AgesecretsError("invalid_rule", message, ExitCode.USAGE)


def _toml_key(item: object, base: Path, cache: dict[Path, str]) -> str:
    if not isinstance(item, dict) or len(item) != 1:
        raise _invalid_rule("Expected a group name or a single file or key field.")
    ((kind, value),) = item.items()
    if kind not in {"file", "key"} or not isinstance(value, str):
        raise _invalid_rule("Recipient file and key fields must be strings.")
    if kind == "key":
        return value
    try:
        path = safe_path(base, value)
        if path not in cache:
            cache[path] = files.read_regular(path).decode("utf-8")
        return cache[path]
    except (OSError, UnicodeDecodeError):
        raise AgesecretsError(
            "rules_eval", "Failed to read recipient file referenced by rules.", ExitCode.USAGE
        ) from None


def _toml_items(value: object) -> list[object]:
    if not isinstance(value, list):
        raise _invalid_rule("Expected a list of recipient items.")
    return value


def _toml_tree(
    items: object,
    groups: dict[str, object],
    trees: dict[str, _TomlTree],
    base: Path,
    cache: dict[Path, str],
) -> _TomlTree:
    # Validate the graph using DFS, sharing group subtrees instead of flattening them.
    stack: list[tuple[str | None, Iterator[object], list[str | _TomlTree]]] = [
        (None, iter(_toml_items(items)), [])
    ]
    active: set[str] = set()
    while True:
        name, cursor, parts = stack[-1]
        for item in cursor:
            if not isinstance(item, str):
                parts.append(_toml_key(item, base, cache))
            elif item in trees:
                parts.append(trees[item])
            elif item in active:
                raise _invalid_rule("Recipient groups must not form cycles.")
            elif item in groups:
                stack.append((item, iter(_toml_items(groups[item])), []))
                active.add(item)
                break
            else:
                raise _invalid_rule("Unknown recipient group.")
        else:
            tree = tuple(parts)
            if name is None:
                return tree
            trees[name] = tree
            active.remove(name)
            stack.pop()
            stack[-1][2].append(tree)


def _toml_leaves(tree: _TomlTree) -> Iterator[str]:
    stack = [iter(tree)]
    visits: dict[int, int] = {}
    while stack:
        item = next(stack[-1], None)
        if item is None:
            stack.pop()
        elif isinstance(item, str):
            yield item
        else:
            # A third traversal of the same subtree cannot add a key or finding.
            # Count visits by identity: hashing a subtree would itself expand the DAG.
            branch = id(item)
            count = visits.get(branch, 0)
            if count < _MAX_GROUP_VISITS:
                visits[branch] = count + 1
                stack.append(iter(item))


def _toml_rules(path: Path, base: Path, *, require_pq: bool) -> dict[str, Rule]:
    try:
        with path.open("rb") as stream:
            raw = tomllib.load(stream)
    except (OSError, ValueError, RecursionError):
        raise AgesecretsError("rules_eval", "Failed to parse TOML rules.", ExitCode.USAGE) from None
    if raw.keys() - {"files", "groups"}:
        raise _invalid_rule("Only files and groups are allowed in TOML rules.")
    definitions = raw.get("files")
    groups = raw.get("groups", {})
    if not isinstance(definitions, dict) or not isinstance(groups, dict):
        raise _invalid_rule("TOML rules need a files table and may include a groups table.")

    cache: dict[Path, str] = {}
    trees: dict[str, _TomlTree] = {}
    for group in groups:
        if group not in trees:
            _toml_tree([group], groups, trees, base, cache)

    rules = {}
    for name, value in definitions.items():
        if not isinstance(value, dict) or value.keys() - {"recipients", "armor"}:
            raise _invalid_rule("Malformed TOML file rule.")
        tree = _toml_tree(value.get("recipients"), groups, trees, base, cache)
        rules[name] = _rule(
            base,
            name,
            {"publicKeys": _toml_leaves(tree), "armor": value.get("armor", False)},
            require_pq=require_pq,
        )
    return rules


def nix_command() -> list[str]:
    """Select the classic evaluator, falling back only when it is absent."""
    if shutil.which("nix-instantiate"):
        return [
            "nix-instantiate",
            "--eval",
            "--strict",
            "--json",
            "--readonly-mode",
            "--option",
            "experimental-features",
            "",
            *_NIX_RESTRICTIONS,
        ]
    if shutil.which("nix"):
        return [
            "nix",
            "--option",
            "experimental-features",
            "nix-command",
            "eval",
            "--json",
            "--impure",
            "--read-only",
            *_NIX_RESTRICTIONS,
        ]
    raise AgesecretsError("missing_nix", "Install nix-instantiate or nix.", ExitCode.DEPENDENCY)


def _nix_environment() -> dict[str, str]:
    child = {
        name: value for name, value in os.environ.items() if not name.startswith(("NIX_", "XDG_"))
    }
    # An explicitly empty user-config list prevents Nix from using its usual fallbacks.
    child.update(NIX_PATH="", NIX_USER_CONF_FILES="")
    # Nix-specific homes take precedence over XDG homes; block both before any fetch.
    child.update(dict.fromkeys(_NIX_BLOCKED_DIRS, os.devnull))
    return child


def evaluate_rules(config: "RepoConfig") -> dict[str, Rule]:
    """Load TOML or evaluate Nix once, then validate the rule map."""
    rules = config.rules
    if rules is None or not rules.is_file():
        raise AgesecretsError(
            "missing_rules", "No rules file found.", ExitCode.USAGE, "Use --rules PATH."
        )
    target = rules.resolve()
    if config.rules_source is None and not target.is_relative_to(config.root):
        raise AgesecretsError(
            "unsafe_path", "Discovered rules must stay inside the repository.", ExitCode.USAGE
        )
    if is_toml_rules(config.selected_rules):
        return _toml_rules(target, rules.parent, require_pq=config.require_pq)
    command = nix_command()
    search_path = ["-I", f"agesecrets-rules={rules.parent}"]
    if target.parent != rules.parent:
        search_path.extend(["-I", f"agesecrets-rules-target={target.parent}"])
    args = ["--argstr", "rulesFile", str(target), "--expr", _EXPRESSION]
    if command[0] == "nix":
        # nix eval needs attribute selection to auto-call the function with --argstr.
        args[-1] = "{ rulesFile }: { result = (" + _EXPRESSION + ") { inherit rulesFile; }; }"
        args.append("result")
    result = subprocess.run(  # noqa: S603
        [*command, *search_path, *args],
        cwd=rules.parent,
        env=_nix_environment(),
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
        raise AgesecretsError(
            "rules_eval",
            "Failed to evaluate agenix rules (Nix ran in restricted mode).",
            ExitCode.USAGE,
        ) from None
    return {
        name: _rule(rules.parent, name, value, require_pq=config.require_pq)
        for name, value in raw.items()
    }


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
            raise AgesecretsError(
                "invalid_target", "Unknown, ambiguous, or duplicate rule target.", ExitCode.USAGE
            )
        selected[matches[0].name] = matches[0]
    return list(selected.values())
