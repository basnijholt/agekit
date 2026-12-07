"""Load Nix or TOML rules and validate paths and recipients."""

import json
import shutil
import subprocess
import tomllib
from dataclasses import dataclass
from itertools import islice
from pathlib import Path
from typing import TYPE_CHECKING, TypeAlias

from . import files
from .config import relative_path, safe_path
from .errors import AgekitError, ExitCode
from .recipients import Recipient, parse_recipient

if TYPE_CHECKING:
    from collections.abc import Iterator

    from .config import RepoConfig

_EXPRESSION = (
    "{ rulesFile }: builtins.mapAttrs "
    "(_: r: { publicKeys = r.publicKeys or null; armor = r.armor or false; }) (import rulesFile)"
)
_MAX_TOML_RECIPIENTS = 1024
_TomlTree: TypeAlias = str | tuple["_TomlTree", ...]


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


def is_toml_rules(path: Path | None) -> bool:
    """Identify TOML rules by their file extension."""
    return path is not None and path.suffix.lower() == ".toml"


def _invalid_rule(message: str) -> AgekitError:
    return AgekitError("invalid_rule", message, ExitCode.USAGE)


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
        raise AgekitError(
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
    stack: list[tuple[str | None, Iterator[object], list[_TomlTree]]] = [
        (None, iter(_toml_items(items)), [])
    ]
    active: set[str] = set()
    while True:
        name, cursor, parts = stack[-1]
        for item in cursor:
            if not isinstance(item, str):
                parts.append(_toml_key(item, base, cache))
            elif item in trees:
                if (tree := trees[item]) != ():
                    parts.append(tree)
            elif item in active:
                raise _invalid_rule("Recipient groups must not form cycles.")
            elif item in groups:
                stack.append((item, iter(_toml_items(groups[item])), []))
                active.add(item)
                break
            else:
                raise _invalid_rule("Unknown recipient group.")
        else:
            # Omit empty branches and collapse aliases so traversal costs scale with leaves.
            tree = parts[0] if len(parts) == 1 else tuple(parts)
            if name is None:
                return tree
            trees[name] = tree
            active.remove(name)
            stack.pop()
            if parts:
                stack[-1][2].append(tree)


def _toml_leaves(tree: _TomlTree) -> "Iterator[str]":
    stack: list[Iterator[_TomlTree]] = [iter((tree,))]
    while stack:
        item = next(stack[-1], None)
        if item is None:
            stack.pop()
        elif isinstance(item, str):
            yield item
        else:
            stack.append(iter(item))


def _toml_rules(path: Path) -> dict[str, Rule]:
    try:
        with path.open("rb") as stream:
            raw = tomllib.load(stream)
    except (OSError, ValueError, RecursionError):
        raise AgekitError("rules_eval", "Failed to parse TOML rules.", ExitCode.USAGE) from None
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
            _toml_tree([group], groups, trees, path.parent, cache)

    rules = {}
    for name, value in definitions.items():
        if not isinstance(value, dict) or value.keys() - {"recipients", "armor"}:
            raise _invalid_rule("Malformed TOML file rule.")
        tree = _toml_tree(value.get("recipients"), groups, trees, path.parent, cache)
        keys = list(islice(_toml_leaves(tree), _MAX_TOML_RECIPIENTS + 1))
        if len(keys) > _MAX_TOML_RECIPIENTS:
            raise _invalid_rule(f"Rule expands to more than {_MAX_TOML_RECIPIENTS} recipients.")
        # Feed the same projection to the validator as the Nix evaluator does.
        rules[name] = _rule(
            path.parent, name, {"publicKeys": keys, "armor": value.get("armor", False)}
        )
    return rules


def nix_command() -> list[str]:
    """Select the classic evaluator, falling back only when it is absent."""
    if shutil.which("nix-instantiate"):
        return ["nix-instantiate", "--eval", "--strict", "--json"]
    if shutil.which("nix"):
        return ["nix", "--extra-experimental-features", "nix-command", "eval", "--json", "--impure"]
    raise AgekitError("missing_nix", "Install nix-instantiate or nix.", ExitCode.DEPENDENCY)


def evaluate_rules(config: "RepoConfig") -> dict[str, Rule]:
    """Load TOML or evaluate Nix once, then validate the rule map."""
    rules = config.rules
    if rules is None or not rules.is_file():
        raise AgekitError(
            "missing_rules", "No rules file found.", ExitCode.USAGE, "Use --rules PATH."
        )
    if is_toml_rules(rules):
        return _toml_rules(rules)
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
