import json
import re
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
    assert _reported_name(repo, "status", cwd=nested) == "root.age"
    repo.user_config('rules = "one/agenix-rules.nix"\n')
    assert _reported_name(repo, "status", cwd=nested) == "ancestor.age"
    repo.paths["AGESECRETS_RULES"] = str(root_secrets)
    assert _reported_name(repo, "status", cwd=nested) == "root.age"
    repo.paths["AGENIX_RULES"] = "../agenix-rules.nix"
    assert _reported_name(repo, "status", cwd=nested) == "ancestor.age"
    assert _reported_name(repo, "--rules", str(root_secrets), "status", cwd=nested) == "root.age"
    del repo.paths["AGENIX_RULES"], repo.paths["AGESECRETS_RULES"], repo.paths["RULES"]
    repo.user_config("")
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


@pytest.mark.parametrize("evaluator", ["nix-instantiate", "nix"])
def test_nix_rules_are_restricted(repo: Repo, evaluator: str) -> None:
    bin_dir = repo.sandbox / "bin"
    if not (bin_dir / evaluator).exists():
        pytest.skip(f"{evaluator} is not installed")
    classic = bin_dir / "nix-instantiate"
    repo.paths["NIX_REMOTE"] = f"local?root={repo.sandbox / 'nix-store'}"
    # Register just the .drv in an isolated store. Without it, read-only mode
    # can fail on the missing .drv before Nix even checks the IFD policy.
    drv = (
        'builtins.derivation { name = "fixture"; system = builtins.currentSystem; '
        'builder = "/nonexistent-fixture-builder"; }'
    )
    if classic.exists():
        repo.run("nix-instantiate", "--no-gc-warning", "--expr", drv)
    else:
        repo.run(
            "nix",
            "--extra-experimental-features",
            "nix-command",
            "eval",
            "--impure",
            "--raw",
            "--expr",
            f"({drv}).drvPath",
        )
    if evaluator == "nix":
        classic.unlink(missing_ok=True)
    diagnostics = repo.sandbox / "nix-stderr"
    binary = bin_dir / evaluator
    real = binary.readlink()
    binary.unlink()
    repo.script(
        evaluator,
        f"""import subprocess, sys
from pathlib import Path
result = subprocess.run([{str(real)!r}, *sys.argv[1:]], capture_output=True, check=False)
Path({str(diagnostics)!r}).write_bytes(result.stderr)
sys.stdout.buffer.write(result.stdout)
sys.stderr.buffer.write(result.stderr)
raise SystemExit(result.returncode)""",
    )
    policy = repo.root / "policy"
    recipients = policy / "recipients"
    recipients.mkdir(parents=True)
    (recipients / "public.txt").write_text(repo.public)
    (policy / "inventory.nix").write_text("builtins.readFile ./recipients/public.txt")
    outside = repo.root / "outside.txt"
    outside.write_text(repo.public)  # Harmless canary; reading it would produce a valid rule.
    repo.paths["NIX_PATH"] = f"outside={repo.root}"
    rules = policy / "secrets.nix"
    rules.write_text('{ "a.age".publicKeys = [ (import ./inventory.nix) ]; }')
    opts = ("status", "--rules", str(rules), "--json")
    assert envelope(repo.cli(*opts), "status", 0)["files"] == [
        {"name": "a.age", "status": "missing", "reason": None}
    ]
    remote_url = "https://agesecrets-fixture.invalid/public.txt"
    for expression, denial in (
        ("builtins.readFile ../outside.txt", "is forbidden in restricted mode"),
        ("builtins.readFile <outside/outside.txt>", "was not found in the Nix search path"),
        (
            f'builtins.fetchurl "{remote_url}"',
            f"access to URI '{remote_url}' is forbidden in restricted mode",
        ),
        (
            f"import ({drv})",
            "because the option 'allow-import-from-derivation' is disabled",
        ),
    ):
        diagnostics.unlink()
        rules.write_text(f'{{ "a.age".publicKeys = [ ({expression}) ]; }}')
        result = repo.cli(*opts)
        envelope(result, "status", 2)
        assert json.loads(result.stdout)["error"]["code"] == "rules_eval", expression
        assert denial in diagnostics.read_text()


@pytest.mark.parametrize("evaluator", ["nix-instantiate", "nix"])
@pytest.mark.parametrize("fetcher", ["fetchurl", "fetchTree"])
def test_nix_rejects_file_fetch_from_symlink(repo: Repo, evaluator: str, fetcher: str) -> None:
    bin_dir = repo.sandbox / "bin"
    if not (bin_dir / evaluator).exists():
        pytest.skip(f"{evaluator} is not installed")
    if evaluator == "nix":
        (bin_dir / "nix-instantiate").unlink(missing_ok=True)
    policy = repo.root / "policy"
    (policy / "recipients").mkdir(parents=True)
    outside = repo.sandbox / "public.txt"
    outside.write_text(repo.public)
    link = policy / "recipients/link.txt"
    link.symlink_to(outside)
    url = json.dumps(link.as_uri())
    fetched = (
        f"builtins.fetchurl {url}"
        if fetcher == "fetchurl"
        else f'(builtins.fetchTree {{ type = "file"; url = {url}; }}).outPath'
    )
    rules = policy / "secrets.nix"
    rules.write_text(f'{{ "a.age".publicKeys = [ (builtins.readFile ({fetched})) ]; }}')
    result = repo.cli("status", "--rules", str(rules), "--json")
    envelope(result, "status", 2)
    error = json.loads(result.stdout)["error"]
    assert error["code"] == "rules_eval"
    assert "cannot contain symlinks" in error["message"]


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


@pytest.mark.parametrize(
    "setting",
    [
        'identity = "identity.key"',
        "op_over_ssh = true",
        "skip_empty_recipients = false",
        "require_pq = false",
    ],
)
def test_repo_config_cannot_set_user_only_settings(nix_free_repo: Repo, setting: str) -> None:
    repo = nix_free_repo
    (repo.root / ".agesecrets.toml").write_text(setting)
    result = repo.cli("status", "--identity", str(repo.key), "--json")
    envelope(result, "status", 2)
    assert json.loads(result.stdout)["error"]["code"] == "config"


@pytest.mark.parametrize("path", ["../outside.nix", "/absolute.nix", "link.toml"])
def test_repo_config_requires_safe_rules_paths(nix_free_repo: Repo, path: str) -> None:
    repo = nix_free_repo
    (repo.root / "secrets.toml").write_text("[files]\n")
    (repo.root / "link.toml").symlink_to("secrets.toml")
    (repo.root / ".agesecrets.toml").write_text(f"rules = {json.dumps(path)}\n")
    result = repo.cli("status", "--json")
    envelope(result, "status", 2)
    assert json.loads(result.stdout)["error"]["code"] == "unsafe_path"


@pytest.mark.parametrize("xdg", [None, "absolute", "relative"])
def test_user_config_accepts_identity_and_skip_empty_recipients(
    repo: Repo, xdg: str | None
) -> None:
    if xdg is not None:
        repo.paths["XDG_CONFIG_HOME"] = str(repo.sandbox / "config") if xdg == "absolute" else xdg
    repo.user_config(f"identity = {json.dumps(str(repo.key))}\nskip_empty_recipients = true\n")
    repo.rules({"a.age": [repo.public]})
    repo.encrypt("a.age", b"fixture")
    envelope(repo.cli("check", "--json", "--no-input"), "check", 0)
    other, _ = repo.generate("other")
    repo.paths["AGESECRETS_IDENTITY"] = str(other)
    envelope(repo.cli("check", "--json", "--no-input"), "check", 4)
    envelope(repo.cli("check", "--json", "--identity", str(repo.key)), "check", 0)
    repo.rules({"a.age": [repo.public, ""]})
    opts = ("set", "a", "--stdin", "--json", "--dry-run")
    envelope(repo.cli(*opts, data=b"fixture"), "set", 0)
    repo.paths["AGESECRETS_SKIP_EMPTY_RECIPIENTS"] = "false"
    envelope(repo.cli(*opts, data=b"fixture"), "set", 3)
    envelope(repo.cli(*opts, "--skip-empty-recipients", data=b"fixture"), "set", 0)


@pytest.mark.parametrize("mode", [0o664, 0o666])
@pytest.mark.parametrize("location", ["file", "directory", "ancestor"])
def test_user_config_rejects_writable_paths(nix_free_repo: Repo, mode: int, location: str) -> None:
    repo = nix_free_repo
    (repo.root / "secrets.toml").write_text("[files]\n")
    repo.user_config("require_pq = false\n")
    path = Path(repo.paths["HOME"]) / ".config/agesecrets/config.toml"
    unsafe = {"file": path, "directory": path.parent, "ancestor": path.parents[2]}[location]
    unsafe.chmod(mode if location == "file" else mode | 0o111)
    result = repo.cli("status", "--json")
    envelope(result, "status", 2)
    assert json.loads(result.stdout)["error"]["code"] == "config"


@pytest.mark.parametrize("location", ["file", "directory"])
def test_user_config_rejects_symlinks(nix_free_repo: Repo, location: str) -> None:
    repo = nix_free_repo
    (repo.root / "secrets.toml").write_text("[files]\n")
    repo.user_config("require_pq = false\n")
    config = Path(repo.paths["HOME"]) / ".config/agesecrets/config.toml"
    link = config if location == "file" else config.parent
    target = link.rename(link.with_suffix(".real"))
    link.symlink_to(target, target_is_directory=location == "directory")
    result = repo.cli("status", "--json")
    envelope(result, "status", 2)
    assert json.loads(result.stdout)["error"]["code"] == "config"


@pytest.mark.parametrize("source", ["cli", "env", "user", "repo"])
def test_option_like_op_document_is_rejected(nix_free_repo: Repo, source: str) -> None:
    repo = nix_free_repo
    args: tuple[str, ...] = ()
    config = 'op_document = "--fixture"\n'
    if source == "cli":
        args = ("--op-document=--fixture",)
    elif source == "env":
        repo.paths["AGESECRETS_OP_DOCUMENT"] = "--fixture"
    elif source == "user":
        repo.user_config(config)
    else:
        (repo.root / ".agesecrets.toml").write_text(config)
    result = repo.cli("status", "--json", *args)
    envelope(result, "status", 2)
    assert json.loads(result.stdout)["error"]["code"] == "config"


def test_op_get_passes_document_after_end_of_options(repo: Repo) -> None:
    repo.rules({"a.age": [repo.public]})
    repo.encrypt("a.age", b"fixture")
    (repo.root / ".agesecrets.toml").write_text('op_document = "Repo document"\n')
    repo.user_config('op_document = "User document"\n')
    for document, args in (
        ("User document", ()),
        ("Env document", ()),
        ("CLI document", ("--op-document", "CLI document")),
    ):
        calls = repo.fake_op(document=document)
        if document == "Env document":
            repo.paths["AGESECRETS_OP_DOCUMENT"] = document
        envelope(repo.cli("check", "--json", *args), "check", 0)
        assert calls.read_bytes() == b"get\n"
        calls.unlink()


def test_release_actions_are_pinned_to_full_shas() -> None:
    root = Path(__file__).resolve().parents[1]
    release = root / ".github/workflows/release.yml"
    if not release.exists() and not (root / ".git").exists():
        pytest.skip("the release workflow is not included in the source distribution")
    actions = re.findall(r"\buses:\s*(\S+)", release.read_text())
    assert actions
    assert all(re.fullmatch(r"[^@]+@[a-f0-9]{40}", action) for action in actions)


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
