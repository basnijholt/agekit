import json
from pathlib import Path

import pytest

from tests.support import LAUNCHER, Repo, envelope


def _reported_name(repo: Repo, *args: str, cwd: Path) -> str:
    result = repo.cli(*args, "--json", cwd=cwd)
    envelope(result, "status", 0)
    name: str = json.loads(result.stdout)["data"]["files"][0]["name"]
    return name


def test_rules_discovery_precedence_and_launcher_outside_checkout(repo: Repo) -> None:
    nested = repo.root / "one" / "two"
    nested.mkdir(parents=True)
    root_secrets = repo.root / "secrets.nix"
    for path, stem in (
        (root_secrets, "root"),
        (nested.parent / "agenix-rules.nix", "ancestor"),
        (nested / "secrets.nix", "local"),
        (nested / "agenix-rules.nix", "local_agenix"),
    ):
        repo.rules({f"{stem}.age": [repo.public]}, path=path)
    result = repo.run(str(LAUNCHER), "list", "--json", cwd=nested)
    assert json.loads(result.stdout)["data"]["files"][0]["name"] == "local_agenix.age"
    (nested / "agenix-rules.nix").unlink()
    assert _reported_name(repo, "status", cwd=nested) == "local.age"
    (nested / "secrets.nix").unlink()
    assert _reported_name(repo, "status", cwd=nested) == "ancestor.age"
    config = repo.root / ".agesecrets.toml"
    config.write_text('rules = "secrets.nix"\n')
    assert _reported_name(repo, "status", cwd=nested) == "root.age"
    repo.paths["RULES"] = "../agenix-rules.nix"
    assert _reported_name(repo, "status", cwd=nested) == "ancestor.age"
    repo.paths["AGENIX_RULES"] = str(root_secrets)
    assert _reported_name(repo, "status", cwd=nested) == "root.age"
    assert (
        _reported_name(repo, "--rules", "../agenix-rules.nix", "status", cwd=nested)
        == "ancestor.age"
    )
    del repo.paths["AGENIX_RULES"], repo.paths["RULES"]
    config.unlink()
    (nested.parent / "agenix-rules.nix").unlink()
    assert _reported_name(repo, "status", cwd=nested) == "root.age"
    root_secrets.unlink()
    repo.rules({"outside.age": [repo.public]}, path=repo.sandbox / "agenix-rules.nix")
    envelope(repo.cli("status", "--json", cwd=nested), "status", 2)


def test_nix_evaluates_once_and_falls_back_only_if_missing(repo: Repo) -> None:
    bin_dir = repo.sandbox / "bin"
    if not (bin_dir / "nix-instantiate").exists() or not (bin_dir / "nix").exists():
        pytest.skip("test needs both Nix evaluators")
    repo.rules({"a.age": [repo.public], "b.age": [repo.public]})
    real = (bin_dir / "nix-instantiate").readlink()
    calls = repo.sandbox / "evaluations"
    (bin_dir / "nix-instantiate").unlink()
    repo.script(
        "nix-instantiate",
        f"""import os
import sys
from pathlib import Path
with Path({str(calls)!r}).open('a') as log:
    log.write('classic\\n')
os.execv({str(real)!r}, [{str(real)!r}, *sys.argv[1:]])""",
    )
    envelope(repo.cli("status", "--json"), "status", 0)
    assert calls.read_text() == "classic\n"
    repo.script("nix-instantiate", "raise SystemExit(1)")
    envelope(repo.cli("status", "--json"), "status", 2)
    (bin_dir / "nix-instantiate").unlink()
    envelope(repo.cli("status", "--json"), "status", 0)
    (bin_dir / "nix").unlink()
    envelope(repo.cli("status", "--json"), "status", 5)


@pytest.mark.parametrize(
    "target", ["../x.age", "/explicitly-unsafe.age", "secrets/link.age", "secrets/folder/x.age"]
)
def test_unsafe_rule_paths_and_symlinks_fail_closed(repo: Repo, target: str) -> None:
    secrets = repo.root / "secrets"
    secrets.mkdir()
    outside = repo.sandbox / "outside"
    outside.mkdir()
    canary = outside / "x.age"
    canary.write_bytes(b"not a ciphertext")
    (secrets / "link.age").symlink_to(canary)
    (secrets / "folder").symlink_to(outside, target_is_directory=True)
    repo.rules({target: [repo.public]})
    envelope(repo.cli("status", "--json"), "status", 2)
    assert canary.read_bytes() == b"not a ciphertext"
    repo.rules({"safe.age": [repo.public]})
    envelope(repo.cli("set", target, "--stdin", "--json", data=b"no"), "set", 2)
    assert not (repo.root / "safe.age").exists()


def test_explicit_toml_personal_key_and_environment_identity(repo: Repo) -> None:
    repo.backup()
    repo.rules({"a.age": [repo.public]})
    repo.encrypt("a.age", b"ok")
    other, foreign = repo.generate("another")
    (repo.root / "recipients/another.txt").write_text(foreign)
    (repo.root / "keys/another.key.age").write_bytes(
        (repo.root / "keys/fixture-pq.key.age").read_bytes()
    )
    (repo.root / ".agesecrets.toml").write_text(
        'recipient = "recipients/fixture.txt"\nlocked_key = "keys/fixture-pq.key.age"\n'
    )
    repo.paths["AGESECRETS_NO_INPUT"] = "true"
    repo.paths["AGESECRETS_IDENTITY"] = str(other)
    envelope(repo.cli("check", "--json"), "check", 4)
    envelope(repo.cli("check", "--identity", str(repo.key), "--json"), "check", 0)
    assert other.is_file()
    assert repo.key.is_file()


def test_repo_override_targets_rules_not_the_callers_files(repo: Repo) -> None:
    repo.rules({"a.age": [repo.public]})
    outside = repo.sandbox / "outside"
    outside.mkdir()
    canary = outside / "canary"
    canary.write_bytes(b"untouched")
    (outside / "a.age").symlink_to(canary)
    outcome = repo.cli(
        "--repo",
        str(repo.root),
        "set",
        "a.age",
        "--stdin",
        "--json",
        data=b"new ciphertext input",
        cwd=outside,
    )
    envelope(outcome, "set", 0)
    assert (repo.root / "a.age").is_file()
    assert canary.read_bytes() == b"untouched"
