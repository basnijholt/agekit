import base64
import json
import os
import struct
import sys
from unittest.mock import patch

import pytest

from agesecrets import files
from agesecrets.config import RepoConfig
from agesecrets.errors import AgesecretsError, ExitCode
from agesecrets.recipients import parse_recipient
from agesecrets.rules import evaluate_rules
from tests.support import Repo, envelope


def _assert_nix_parity(repo: Repo, assertions: str) -> None:
    # Compare actual Rule objects while running Nix with the fixture's isolated environment.
    script = """
from pathlib import Path
from agesecrets.config import RepoConfig
from agesecrets.rules import evaluate_rules
root = Path.cwd()
toml, nix = (evaluate_rules(RepoConfig(root, root, root / name, require_pq=False))
             for name in ('policy.TOML', 'policy.rules'))
assert toml == nix
"""
    repo.run(sys.executable, "-c", script + assertions)


def test_toml_and_nix_rules_are_equivalent(repo: Repo) -> None:
    _, other = repo.generate("other")
    _, classic = repo.generate("classic", pq=False)
    inline = json.dumps(other + "\n")
    (repo.root / "public.txt").write_text(repo.public + "\n")
    (repo.root / "blank.txt").write_text(" \t\n")
    (repo.root / "policy.TOML").write_text(f"""
[groups]
both = ["personal", "other"]
personal = [{{ file = "public.txt" }}]
other = [{{ key = {inline} }}]
[files."good.age"]
recipients = ["both"]
armor = true
[files."issues.age"]
recipients = ["both", "personal", {{ key = "{classic}" }}, {{ key = " " }}, {{ key = "invalid" }}]
[files."skip.age"]
recipients = [{{ key = " " }}, "personal"]
[files."blank.age"]
recipients = [{{ file = "blank.txt" }}]
[files."empty.age"]
recipients = []
""")
    (repo.root / "policy.rules").write_text(f"""
let
  personal = builtins.readFile ./public.txt;
  both = [ personal {inline} ];
in {{
  "good.age" = {{ publicKeys = both; armor = true; }};
  "issues.age".publicKeys = both ++ [ personal "{classic}" " " "invalid" ];
  "skip.age".publicKeys = [ " " personal ];
  "blank.age".publicKeys = [ (builtins.readFile ./blank.txt) ];
  "empty.age".publicKeys = [];
}}
""")
    _assert_nix_parity(
        repo,
        """
assert toml['good.age'].issues == ()
assert toml['issues.age'].issues == (
    'duplicate_recipient', 'empty_recipient', 'invalid_recipient', 'mixed_recipients'
)
""",
    )
    for name in ("policy.TOML", "policy.rules"):
        opts = ("--rules", name, "--stdin", "--json", "--dry-run")
        envelope(repo.cli("set", "skip", *opts, data=b"fixture"), "set", 3)
        envelope(
            repo.cli("set", "skip", *opts, "--skip-empty-recipients", data=b"fixture"), "set", 0
        )
        envelope(
            repo.cli("set", "blank", *opts, "--skip-empty-recipients", data=b"fixture"), "set", 3
        )


def _inline_keys(keys: list[str]) -> str:
    return ", ".join(f"{{key = {json.dumps(key)}}}" for key in keys)


def _repeated_group(keys: list[str], depth: int) -> str:
    return f"[groups]\ng0 = [{_inline_keys(keys)}]\n" + "".join(
        f'g{i} = ["g{i - 1}", "g{i - 1}"]\n' for i in range(1, depth + 1)
    )


def test_large_and_repeated_recipient_lists_match_nix(repo: Repo) -> None:
    # Synthetic SSH public blobs: length-prefixed algorithm and 32-byte key.
    prefix = struct.pack(">I11sI", 11, b"ssh-ed25519", 32)
    keys = [
        f"ssh-ed25519 {base64.b64encode(prefix + i.to_bytes(32, 'big')).decode()}"
        for i in range(1025)
    ]
    leaf = [keys[0], keys[2], "", "invalid"]
    (repo.root / "policy.TOML").write_text(
        _repeated_group(leaf, 11)
        + f"""[files."flat.age"]
recipients = [{_inline_keys(keys)}]
[files."repeated.age"]
recipients = [{_inline_keys(keys[-1:])}, "g11", {_inline_keys(keys[1:2])}]
"""
    )
    repo.rules(
        {"flat.age": keys, "repeated.age": [keys[-1], *(leaf * 2048), keys[1]]},
        path=repo.root / "policy.rules",
    )
    _assert_nix_parity(
        repo,
        """
assert len(toml['flat.age'].recipients) == 1025
assert toml['flat.age'].issues == ()
assert toml['repeated.age'].issues == (
    'duplicate_recipient', 'empty_recipient', 'invalid_recipient'
)
""",
    )


def test_toml_discovery_respects_explicit_and_nix_precedence(nix_free_repo: Repo) -> None:
    repo = nix_free_repo
    nested = repo.root / "one/two"
    nested.mkdir(parents=True)
    ancestor, nix, local, root = (
        nested.parent / "agenix-rules.nix",
        repo.root / "secrets.nix",
        nested / "secrets.toml",
        repo.root / "secrets.toml",
    )
    override = repo.root / "custom.toml"
    for path in (ancestor, nested.parent / "secrets.toml", repo.sandbox / "secrets.toml"):
        path.touch()
    for path, stem in ((local, "local"), (root, "root"), (override, "override")):
        path.write_text(f'[files."{stem}.age"]\nrecipients = []\n')

    def reported(*args: str) -> str:
        result = repo.cli("status", "--json", *args, cwd=nested)
        envelope(result, "status", 0)
        name: str = json.loads(result.stdout)["data"]["files"][0]["name"]
        return name

    config = repo.root / ".agesecrets.toml"
    config.write_text('rules = "custom.toml"\n')
    assert reported() == "override.age"
    config.unlink()
    assert reported("--rules", "secrets.toml") == "local.age"
    for path in (ancestor, nix):
        path.touch()
        selected = repo.cli("status", "--json", cwd=nested)
        envelope(selected, "status", 5)
        assert json.loads(selected.stdout)["error"]["code"] == "missing_nix"
        path.unlink()
    assert reported() == "local.age"
    local.unlink()
    assert reported() == "root.age"
    root.unlink()
    missing = repo.cli("status", "--json", cwd=nested)
    envelope(missing, "status", 2)
    assert json.loads(missing.stdout)["error"]["code"] == "missing_rules"


@pytest.mark.parametrize("selection", ["discovery", "cli", "user", "environment"])
def test_symlinked_toml_rules_use_selected_path(nix_free_repo: Repo, selection: str) -> None:
    repo = nix_free_repo
    policies = repo.root / "policies"
    policies.mkdir()
    (policies / "policy").write_text('[files."a.age"]\nrecipients = [{file = "public.txt"}]\n')
    _, other = repo.generate("other")
    (policies / "public.txt").write_text(other)
    (repo.root / "public.txt").write_text(repo.public)
    (repo.root / "secrets.toml").symlink_to("policies/policy")
    (repo.root / ".gitattributes").write_text("*.age diff=age\n")
    repo.run("git", "config", "diff.age.cachetextconv", "false")
    args: tuple[str, ...] = ()
    if selection == "cli":
        args = ("--rules", "secrets.toml")
    elif selection == "user":
        repo.user_config('rules = "secrets.toml"\n')
    elif selection == "environment":
        repo.paths["AGESECRETS_RULES"] = "secrets.toml"
    plaintext = b"symlinked policy fixture"
    result = repo.cli("set", "a", "--stdin", "--write-lock", "--json", *args, data=plaintext)
    envelope(result, "set", 0)
    assert not (policies / "a.age").exists()
    assert repo.run("age", "-d", "-i", str(repo.key), "a.age").stdout == plaintext
    status = envelope(repo.cli("status", "--strict", "--json", *args), "status", 0)
    assert status == {
        "files": [{"name": "a.age", "status": "ok", "reason": None}],
        "lockfile_active": True,
    }
    result = repo.cli("doctor", "--json", *args)
    envelope(result, "doctor", 0)
    body = json.loads(result.stdout)
    assert body["data"]["tools"]["nix"] is False
    assert [w["code"] for w in body["warnings"]] == ["optional_op"]


def test_explicit_nix_symlink_keeps_resolved_rule_paths(repo: Repo) -> None:
    nested = repo.root / "nested"
    nested.mkdir()
    repo.rules({"a.age": [repo.public]}, path=nested / "policy.toml")
    (repo.root / "policy").symlink_to("nested/policy.toml")
    envelope(
        repo.cli("set", "a", "--rules", "policy", "--stdin", "--json", data=b"fixture"), "set", 0
    )
    assert (nested / "a.age").is_file()
    assert not (repo.root / "a.age").exists()


def test_nix_free_toml_workflow(nix_free_repo: Repo) -> None:
    repo = nix_free_repo
    name = "secrets/token.age"
    attrs = repo.root / ".gitattributes"
    attrs.write_text(f"{name} diff=age\n")
    repo.run("git", "config", "diff.age.cachetextconv", "false")
    rules = repo.root / "secrets.toml"
    document = f'[files."{name}"]\nrecipients = [{{ key = "{repo.public}" }}]\n'
    rules.write_text(document)
    plaintext = b"synthetic TOML fixture"
    envelope(
        repo.cli("set", "token", "--stdin", "--write-lock", "--json", data=plaintext), "set", 0
    )
    identity = ("--no-input", "--identity", str(repo.key))
    envelope(repo.cli("check", "--strict", "--json", *identity), "check", 0)
    rules.write_text(document + "armor = true\n")
    envelope(repo.cli("status", "--strict", "--json"), "status", 3)
    rekey = envelope(repo.cli("rekey", "--stale-only", "--json", *identity), "rekey", 0)
    assert rekey["files"] == [name]
    status = envelope(repo.cli("status", "--strict", "--json"), "status", 0)
    assert status == {
        "files": [{"name": name, "status": "ok", "reason": None}],
        "lockfile_active": True,
    }
    assert (
        json.loads((repo.root / "agesecrets.lock.json").read_bytes())["files"][name]["armor"]
        is True
    )
    decrypted = repo.cli("decrypt", "token", "--stdout", *identity)
    assert (decrypted.returncode, decrypted.stdout, decrypted.stderr) == (0, plaintext, b"")
    healthy = repo.cli("doctor", "--json")
    assert envelope(healthy, "doctor", 0)["tools"] == {
        "age": True,
        "git": True,
        "nix": False,
        "op": False,
    }
    assert [w["code"] for w in json.loads(healthy.stdout)["warnings"]] == ["optional_op"]
    attrs.unlink()
    rules.write_text(document.replace(repo.public, "malformed"))
    failed = repo.cli("doctor", "--json")
    envelope(failed, "doctor", 3)
    assert [(w["code"], w["file"]) for w in json.loads(failed.stdout)["warnings"]] == [
        ("invalid_recipient", name),
        ("gitattributes", name),
        ("optional_op", None),
    ]


@pytest.mark.parametrize(
    ("kind", "exit_code", "finding"), [("nix", 5, "missing_nix"), ("none", 3, "missing_rules")]
)
def test_doctor_skips_nix_only_when_not_needed(
    nix_free_repo: Repo, kind: str, exit_code: int, finding: str
) -> None:
    repo = nix_free_repo
    (repo.root / ".gitattributes").write_text("*.age diff=age\n")
    repo.run("git", "config", "diff.age.cachetextconv", "false")
    if kind == "nix":
        repo.rules({"token.age": [repo.public]})
    result = repo.cli("doctor", "--json")
    assert envelope(result, "doctor", exit_code)["tools"] == {
        "age": True,
        "git": True,
        "nix": False,
        "op": False,
    }
    assert [w["code"] for w in json.loads(result.stdout)["warnings"]] == [
        finding,
        "optional_op",
        *(["no_lockfile"] if kind == "nix" else []),
    ]


@pytest.mark.parametrize(
    "document",
    [
        "[groups]\nempty = []",
        "files = []",
        "groups = []\n[files]",
        'rules = "secrets.nix"\n[files]',
        '[files]\n"a.age" = false',
        '[files."a.age"]\narmor = false',
        '[files."a.age"]\nrecipients = "group"',
        '[files."a.age"]\nrecipients = []\nunknown = false',
        '[files."a.age"]\nrecipients = []\narmor = 1',
        '[files."./a.age"]\nrecipients = []',
        '[files."a.age"]\nrecipients = ["unknown"]',
        '[files."a.age"]\nrecipients = [{key = "one", file = "two"}]',
        '[files."a.age"]\nrecipients = [{key = false}]',
        '[files."a.age"]\nrecipients = [{}]',
        '[files]\n[groups]\nunused = "not a list"',
        "[files]\n[groups]\nunused = [1]",
        '[files]\n[groups]\nunused = ["unknown"]',
        '[files]\n[groups]\na = ["a"]',
        '[files]\n[groups]\na = ["b"]\nb = ["a"]',
    ],
)
def test_toml_rejects_invalid_schema_even_in_unused_groups(
    nix_free_repo: Repo, document: str
) -> None:
    error = _toml_status(nix_free_repo, document.encode())["error"]
    assert isinstance(error, dict)
    assert error["code"] == "invalid_rule"


def _toml_status(repo: Repo, document: bytes, *, code: int = 2) -> dict[str, object]:
    (repo.root / "secrets.toml").write_bytes(document)
    result = repo.cli("status", "--json")
    envelope(result, "status", code)
    body: dict[str, object] = json.loads(result.stdout)
    return body


def test_toml_empty_files_table_is_valid(nix_free_repo: Repo) -> None:
    assert _toml_status(nix_free_repo, b"[files]\n", code=0)["data"] == {
        "files": [],
        "lockfile_active": False,
    }


def test_shared_toml_subtrees_are_not_flattened(nix_free_repo: Repo) -> None:
    repo = nix_free_repo
    path = repo.root / "secrets.toml"
    path.write_text(_repeated_group([repo.public], 12) + '[files."a.age"]\nrecipients = ["g12"]\n')
    with patch("agesecrets.rules.parse_recipient", wraps=parse_recipient) as parse:
        rule = evaluate_rules(RepoConfig(repo.root, repo.root, path))["a.age"]
        assert rule.issues == ("duplicate_recipient",)
        assert parse.call_count == 2


@pytest.mark.parametrize(
    "document",
    [
        pytest.param(b"[files", id="malformed"),
        pytest.param(b"[files]\n# \xff", id="invalid-utf8"),
        pytest.param(b"value = " + b"9" * 5000, id="oversized-integer"),
        pytest.param(b"value = " + b"[" * 2000 + b"0" + b"]" * 2000, id="deep-array"),
    ],
)
def test_toml_parse_errors_do_not_fall_back_to_nix(nix_free_repo: Repo, document: bytes) -> None:
    assert _toml_status(nix_free_repo, document)["error"] == {
        "code": "rules_eval",
        "message": "Failed to parse TOML rules.",
        "hint": None,
    }


@pytest.mark.parametrize(
    ("name", "code"),
    [
        ("missing", "rules_eval"),
        ("dir", "rules_eval"),
        ("fifo", "rules_eval"),
        ("bad-utf8", "rules_eval"),
        ("link/bad-utf8", "unsafe_path"),
        ("../escape", "unsafe_path"),
        ("/absolute", "unsafe_path"),
        ("a\\b", "unsafe_path"),
        ("a\tb", "unsafe_path"),
    ],
)
def test_toml_recipient_file_errors_in_unused_groups(
    nix_free_repo: Repo, name: str, code: str
) -> None:
    repo = nix_free_repo
    (repo.root / "dir").mkdir()
    (repo.root / "link").symlink_to("dir", target_is_directory=True)
    (repo.root / "bad-utf8").write_bytes(b"\xff")
    os.mkfifo(repo.root / "fifo")
    document = f"[files]\n[groups]\nunused = [{{file = {json.dumps(name)}}}]".encode()
    error = _toml_status(repo, document)["error"]
    assert isinstance(error, dict)
    assert error["code"] == code
    if code == "rules_eval":
        assert error["message"] == "Failed to read recipient file referenced by rules."


def test_toml_recipient_file_cache_and_single_key_validation(nix_free_repo: Repo) -> None:
    repo = nix_free_repo
    public = repo.root / "public.txt"
    read_from = repo.root / "secrets.toml"
    multiline = json.dumps(f"{repo.public}\n{repo.public}")
    read_from.write_text(f"""
[groups]
shared = [{{file = "public.txt"}}]
[files."file.age"]
recipients = ["shared", {{file = "./public.txt"}}]
[files."inline.age"]
recipients = [{{key = {multiline}}}]
""")
    config = RepoConfig(repo.root, repo.root, read_from)
    public.write_text(repo.public + "\n")
    with patch.object(files, "read_regular", wraps=files.read_regular) as read:
        assert evaluate_rules(config)["file.age"].issues == ("duplicate_recipient",)
        read.assert_called_once_with(public)
    public.write_text(json.loads(multiline))
    assert all(rule.issues == ("invalid_recipient",) for rule in evaluate_rules(config).values())
    with (
        patch.object(files, "read_regular", side_effect=PermissionError("private diagnostic")),
        pytest.raises(AgesecretsError) as error,
    ):
        evaluate_rules(config)
    assert (error.value.code, error.value.exit_code, error.value.message) == (
        "rules_eval",
        ExitCode.USAGE,
        "Failed to read recipient file referenced by rules.",
    )
