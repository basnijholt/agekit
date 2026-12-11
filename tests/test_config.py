import json
import os
import re
import tarfile
from argparse import Namespace
from pathlib import Path

import pytest

from agesecrets.config import load_config
from agesecrets.errors import AgesecretsError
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
    denied = repo.cli("status", "--json")
    envelope(denied, "status", 2)
    assert "Nix ran in restricted mode" in json.loads(denied.stdout)["error"]["message"]
    (bin_dir / "nix-instantiate").unlink()
    envelope(repo.cli("status", "--json"), "status", 0)
    (bin_dir / "nix").unlink()
    envelope(repo.cli("status", "--json"), "status", 5)


def _capture_nix(repo: Repo, evaluator: str) -> tuple[Path, Path, Path]:
    bin_dir = repo.sandbox / "bin"
    binary = bin_dir / evaluator
    if not binary.exists():
        pytest.skip(f"{evaluator} is not installed")
    if evaluator == "nix":
        (bin_dir / "nix-instantiate").unlink(missing_ok=True)
    diagnostics = repo.sandbox / "nix-stderr"
    invocation = repo.sandbox / "nix-argv"
    real = binary.readlink()
    binary.unlink()
    repo.script(
        evaluator,
        f"""import json, os, subprocess, sys
from pathlib import Path
assert {{key: value for key, value in os.environ.items() if key.startswith('NIX_')}} == {{
    'NIX_PATH': '', 'NIX_USER_CONF_FILES': '', 'NIX_CACHE_HOME': os.devnull,
    'NIX_CONFIG_HOME': os.devnull, 'NIX_DATA_HOME': os.devnull, 'NIX_STATE_HOME': os.devnull,
}}
for key in ('HOME', 'XDG_CACHE_HOME', 'XDG_CONFIG_HOME', 'XDG_CONFIG_DIRS',
            'XDG_DATA_HOME', 'XDG_STATE_HOME'):
    assert os.environ[key] == os.devnull, key
assert 'XDG_RUNTIME_DIR' not in os.environ and 'XDG_DATA_DIRS' not in os.environ
Path({str(invocation)!r}).write_text(json.dumps(sys.argv[1:]))
result = subprocess.run([{str(real)!r}, *sys.argv[1:]], capture_output=True, check=False)
Path({str(diagnostics)!r}).write_bytes(result.stderr)
sys.stdout.buffer.write(result.stdout)
sys.stderr.buffer.write(result.stderr)
raise SystemExit(result.returncode)""",
    )
    return real, diagnostics, invocation


@pytest.mark.parametrize("evaluator", ["nix-instantiate", "nix"])
def test_discovered_nix_link_can_import_target_sibling(repo: Repo, evaluator: str) -> None:
    _, _, invocation = _capture_nix(repo, evaluator)
    hosts = repo.root / "hosts"
    hosts.mkdir()
    common = repo.root / "common"
    common.mkdir()
    (common / "key.nix").write_text(json.dumps(repo.public))
    (common / "secrets.nix").write_text('{ "a.age".publicKeys = [ (import ./key.nix) ]; }')
    (hosts / "secrets.nix").symlink_to("../common/secrets.nix")
    repo.encrypt("hosts/a.age", b"fixture")
    result = repo.cli("status", "--json", "--strict", cwd=hosts)
    assert envelope(result, "status", 0)["files"] == [
        {"name": "a.age", "status": "shape_ok", "reason": "anonymous_recipients"}
    ]
    argv = json.loads(invocation.read_text())
    assert f"agesecrets-rules={hosts}" in argv
    assert f"agesecrets-rules-target={common}" in argv


@pytest.mark.parametrize("extension", ["nix", "toml"])
def test_discovered_link_cannot_select_external_rules(repo: Repo, extension: str) -> None:
    external = repo.sandbox / "outside"
    external.mkdir()
    name = f"secrets.{extension}"
    target = external / name
    if extension == "nix":
        repo.rules({"a.age": [repo.public]}, path=target)
    else:
        target.write_text("[files]\n")
    link = repo.root / name
    link.symlink_to(Path("../outside") / name)
    result = repo.cli("status", "--json")
    envelope(result, "status", 2)
    error = json.loads(result.stdout)["error"]
    assert error["code"] == "unsafe_path"
    assert "inside the repository" in error["message"]
    envelope(repo.cli("status", "--rules", str(link), "--json"), "status", 0)


def test_dangling_in_repo_rules_link_does_not_mask_toml(nix_free_repo: Repo) -> None:
    repo = nix_free_repo
    (repo.root / "agenix-rules.nix").symlink_to("missing.nix")
    (repo.root / "secrets.toml").write_text(
        f'[files."a.age"]\nrecipients = [{{ key = "{repo.public}" }}]\n'
    )
    report = repo.cli("status", "--json")
    assert envelope(report, "status", 0)["files"] == [
        {"name": "a.age", "status": "missing", "reason": None}
    ]


@pytest.mark.parametrize("kind", ["external", "dangling-external", "loop", "parent-loop"])
def test_unsafe_discovery_is_reported_by_status_and_doctor(nix_free_repo: Repo, kind: str) -> None:
    repo = nix_free_repo
    link = repo.root / "agenix-rules.nix"
    external = repo.sandbox / "external.nix"
    target = Path("../external.nix")
    if kind == "external":
        external.write_text("{}\n")
    elif kind == "loop":
        target = Path(link.name)
    elif kind == "parent-loop":
        (repo.root / "loop").symlink_to("loop", target_is_directory=True)
        target = Path("loop/external.nix")
    link.symlink_to(target)
    (repo.root / "secrets.toml").write_text("[files]\n")
    (repo.root / ".gitattributes").write_text("*.age diff=age\n")
    repo.run("git", "config", "diff.age.cachetextconv", "false")
    status = repo.cli("status", "--json")
    envelope(status, "status", 2)
    assert json.loads(status.stdout)["error"]["code"] == "unsafe_path"
    doctor = repo.cli("doctor", "--json")
    envelope(doctor, "doctor", 3)
    findings = {w["code"] for w in json.loads(doctor.stdout)["warnings"]}
    assert findings.isdisjoint({"missing_rules", "missing_nix", "rules_eval"})
    assert "unsafe_path" in findings


@pytest.mark.parametrize("evaluator", ["nix-instantiate", "nix"])
def test_nix_rules_are_restricted(repo: Repo, evaluator: str) -> None:
    _, diagnostics, _ = _capture_nix(repo, evaluator)
    policy = repo.root / "policy"
    recipients = policy / "recipients"
    recipients.mkdir(parents=True)
    (recipients / "public.txt").write_text(repo.public)
    (recipients / "alias.txt").symlink_to("public.txt")
    (policy / "inventory.nix").write_text("builtins.readFile ./recipients/alias.txt")
    outside = repo.root / "outside"
    outside.mkdir()
    public = outside / "public.txt"
    public.write_text(repo.public)
    archive = outside / "public.tar.gz"
    with tarfile.open(archive, "w:gz") as tar:
        tar.add(public, arcname="public.txt")
    (policy / "result").symlink_to(outside, target_is_directory=True)
    (policy / "external.txt").symlink_to(public)
    (policy / "external.tar.gz").symlink_to(archive)
    user_conf = repo.sandbox / "nix.conf"
    flags = "extra-experimental-features = flakes fetch-tree"
    user_conf.write_text(flags)
    parent_cache = repo.sandbox / "nix-cache"
    parent_cache.mkdir()
    config_home = repo.sandbox / "nix-config"
    config_dirs = repo.sandbox / "xdg-config-dirs"
    config_home.mkdir()
    (config_home / "nix.conf").write_text(flags)
    (config_dirs / "nix").mkdir(parents=True)
    (config_dirs / "nix/nix.conf").write_text(flags)
    repo.paths.update(
        NIX_PATH=f"outside={outside}",
        NIX_CONFIG=flags,
        NIX_USER_CONF_FILES=str(user_conf),
        NIX_CACHE_HOME=str(parent_cache),
        NIX_CONFIG_HOME=str(config_home),
        NIX_TEST_SENTINEL="fixture",
        XDG_CONFIG_DIRS=str(config_dirs),
        XDG_DATA_DIRS=str(repo.sandbox / "xdg-data-dirs"),
    )
    rules = policy / "secrets.nix"
    rules.write_text('{ "a.age".publicKeys = [ (import ./inventory.nix) ]; }')
    opts = ("status", "--rules", str(rules), "--json")
    assert envelope(repo.cli(*opts), "status", 0)["files"] == [
        {"name": "a.age", "status": "missing", "reason": None}
    ]
    remote_url = "https://agesecrets-fixture.invalid/public.txt"
    file_url = json.dumps((policy / "external.txt").as_uri())
    tar_url = json.dumps((policy / "external.tar.gz").as_uri())
    restricted = "is forbidden in restricted mode"
    no_cache = rf"creating directory [^\n]*{re.escape(os.devnull)}"
    local_fetches = (f"builtins.fetchurl {file_url}", f"builtins.fetchTarball {tar_url}")
    missing_fetch_tree = "attribute 'fetchTree' missing"
    for expression, denial in (
        ("builtins.readFile ../outside/public.txt", restricted),
        ("builtins.readFile <outside/public.txt>", "was not found in the Nix search path"),
        ("builtins.readFile ./external.txt", restricted),
        ('builtins.hashFile "sha256" ./external.txt', restricted),
        ("builtins.readDir ./result", restricted),
        *((fetch, no_cache) for fetch in local_fetches),
        (f"builtins.fetchTree {file_url}", missing_fetch_tree),
        ('builtins.fetchTree { type = "indirect"; id = "nixpkgs"; }', missing_fetch_tree),
        (
            'builtins.getFlake "nixpkgs"',
            "experimental Nix feature 'flakes' is disabled|attribute 'getFlake' missing",
        ),
        (
            f'builtins.fetchurl "{remote_url}"',
            f"access to URI '{re.escape(remote_url)}' {restricted}",
        ),
    ):
        diagnostics.unlink()
        rules.write_text(f'{{ "a.age".publicKeys = [ ({expression}) ]; }}')
        result = repo.cli(*opts)
        envelope(result, "status", 2)
        assert json.loads(result.stdout)["error"]["code"] == "rules_eval", expression
        stderr = diagnostics.read_text()
        assert re.search(denial, stderr), (expression, stderr)
        if expression in local_fetches:
            assert "addToStore" not in stderr
        assert not list(parent_cache.iterdir())


@pytest.mark.parametrize("evaluator", ["nix-instantiate", "nix"])
def test_nix_rules_deny_import_from_derivation(repo: Repo, evaluator: str) -> None:
    real, diagnostics, invocation = _capture_nix(repo, evaluator)
    drv = (
        'builtins.derivation { name = "fixture"; system = builtins.currentSystem; '
        'builder = "/nonexistent-fixture-builder"; }'
    )
    (repo.root / "secrets.nix").write_text(f'{{ "a.age".publicKeys = [ (import ({drv})) ]; }}')
    result = repo.cli("status", "--json")
    envelope(result, "status", 2)
    assert json.loads(result.stdout)["error"]["code"] == "rules_eval"
    assert re.search(r"error: path '.*-fixture\.drv' is not valid", diagnostics.read_text())

    # The dummy store denies IFD before Nix reaches its policy check. Replay the
    # exact evaluator arguments with only the store changed, and register just
    # the synthetic .drv there to reach that check without running a builder.
    fixture_store = f"local?root={repo.sandbox / 'nix-store'}"
    register = (
        ["--no-gc-warning", "--expr", drv]
        if evaluator == "nix-instantiate"
        else [
            "--option",
            "experimental-features",
            "nix-command",
            "eval",
            "--impure",
            "--raw",
            "--expr",
            f"({drv}).drvPath",
        ]
    )
    repo.run(str(real), "--store", fixture_store, *register)
    argv: list[str] = json.loads(invocation.read_text())
    store_value = argv.index("--store") + 1
    assert argv[store_value] == "dummy://"
    argv[store_value] = fixture_store
    denied = repo.run(str(real), *argv, check=False)
    assert denied.returncode != 0
    assert b"because the option 'allow-import-from-derivation' is disabled" in denied.stderr


@pytest.mark.parametrize("target", ["../x.age", "/explicitly-unsafe.age", "x.age", "folder/x.age"])
def test_unsafe_rule_paths_and_symlinks_fail_closed(repo: Repo, target: str) -> None:
    outside = repo.sandbox / "outside"
    outside.mkdir()
    canary = outside / "x.age"
    canary.write_bytes(b"not a ciphertext")
    if target == "x.age":
        (repo.root / "x.age").symlink_to(canary)
    elif target == "folder/x.age":
        (repo.root / "folder").symlink_to(outside, target_is_directory=True)
    symlink = not target.startswith(("..", "/"))
    message = (
        "Repository paths cannot use symlinks."
        if symlink
        else "Expected a safe relative repository path."
    )
    repo.rules({target: [repo.public]})
    rejected_rule = repo.cli("status", "--json")
    envelope(rejected_rule, "status", 2)
    assert json.loads(rejected_rule.stdout)["error"] == {
        "code": "unsafe_path",
        "message": message,
        "hint": None,
    }
    repo.rules({"safe.age": [repo.public]})
    rejected_target = repo.cli("set", target, "--stdin", "--json", data=b"no")
    envelope(rejected_target, "set", 2)
    target_message = "Unknown, ambiguous, or duplicate rule target." if symlink else message
    assert json.loads(rejected_target.stdout)["error"]["message"] == target_message
    assert canary.read_bytes() == b"not a ciphertext"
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
    if path == "link.toml":
        (repo.root / path).symlink_to("secrets.toml")
    (repo.root / ".agesecrets.toml").write_text(f"rules = {json.dumps(path)}\n")
    result = repo.cli("status", "--json")
    envelope(result, "status", 2)
    error = json.loads(result.stdout)["error"]
    assert error["code"] == "unsafe_path"
    assert error["message"] == (
        "Repository paths cannot use symlinks."
        if path == "link.toml"
        else "Expected a safe relative repository path."
    )


@pytest.mark.parametrize("source", ["cli", "AGESECRETS_RULES", "AGENIX_RULES", "user"])
def test_overridden_repo_rules_path_is_not_validated(nix_free_repo: Repo, source: str) -> None:
    repo = nix_free_repo
    (repo.root / ".agesecrets.toml").write_text('rules = "../unsafe.toml"\n')
    (repo.root / "selected.toml").write_text("[files]\n")
    args: tuple[str, ...] = ()
    if source == "cli":
        args = ("--rules", "selected.toml")
    elif source == "user":
        repo.user_config('rules = "selected.toml"\n')
    else:
        repo.paths[source] = "selected.toml"
    envelope(repo.cli("status", "--json", *args), "status", 0)


@pytest.mark.parametrize("style", ["relative", "tilde"])
def test_user_config_identity_uses_user_paths(nix_free_repo: Repo, style: str) -> None:
    repo = nix_free_repo
    (repo.root / "secrets.toml").write_text(
        f'[files."a.age"]\nrecipients = [{{ key = "{repo.public}" }}]\n'
    )
    repo.encrypt("a.age", b"fixture")
    home = Path(repo.paths["HOME"])
    identity_dir = home if style == "tilde" else home / ".config/agesecrets"
    identity_dir.mkdir(parents=True, exist_ok=True)
    sample = "user-fixture.key"
    key = identity_dir / sample
    key.write_bytes(repo.key.read_bytes())
    key.chmod(0o600)
    relative = f"~/{sample}" if style == "tilde" else sample
    repo.user_config(f"identity = {json.dumps(relative)}\n")
    wrong, _ = repo.generate("repo-decoy")
    (repo.root / sample).write_bytes(wrong.read_bytes())
    envelope(repo.cli("check", "--json", "--no-input"), "check", 0)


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
    path = repo.user_config("require_pq = false\n")
    unsafe = {"file": path, "directory": path.parent, "ancestor": path.parents[2]}[location]
    unsafe.chmod(mode if location == "file" else mode | 0o111)
    result = repo.cli("status", "--json")
    envelope(result, "status", 2)
    assert json.loads(result.stdout)["error"]["code"] == "config"


@pytest.mark.parametrize(
    "target",
    [
        "trusted",
        "writable-file",
        "writable-directory",
        "link-parent",
        "writable-parent",
        "writable-hop",
    ],
)
def test_user_config_checks_symlink_chains(nix_free_repo: Repo, target: str) -> None:
    repo = nix_free_repo
    (repo.root / "secrets.toml").write_text("[files]\n")
    config = repo.user_config('rules = "selected.toml"\n')
    (repo.root / "selected.toml").write_text(
        f'[files."a.age"]\nrecipients = [{{ key = "{repo.public}" }}]\n'
    )
    if target in {"link-parent", "writable-parent", "writable-hop"}:
        directory = config.parents[1].rename(repo.sandbox / "linked-config")
        if target == "writable-parent":
            directory.chmod(0o775)
        elif target == "writable-hop":
            untrusted = repo.sandbox / "untrusted"
            untrusted.mkdir()
            untrusted.chmod(0o775)
            hop = untrusted / "hop"
            hop.symlink_to(directory, target_is_directory=True)
            directory = hop
        config.parents[1].symlink_to(directory, target_is_directory=True)
    else:
        config_dir = repo.sandbox / "immutable-config"
        config_dir.mkdir()
        actual = config.rename(config_dir / "actual.toml")
        actual.chmod(0o664 if target == "writable-file" else 0o644)
        if target == "writable-directory":
            config_dir.chmod(0o777)
        alias = config_dir / "selected.toml"
        alias.symlink_to(actual.name)
        config.symlink_to(alias)
    result = repo.cli("status", "--json")
    if target in {"trusted", "link-parent"}:
        assert envelope(result, "status", 0)["files"] == [
            {"name": "a.age", "status": "missing", "reason": None}
        ]
    else:
        envelope(result, "status", 2)
        assert json.loads(result.stdout)["error"]["code"] == "config"


def test_explicit_config_works_when_home_cannot_be_resolved(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def unknown_home(_cls: type[Path]) -> Path:
        raise RuntimeError("fixture: uid has no passwd entry")

    monkeypatch.delenv("HOME", raising=False)
    monkeypatch.delenv("XDG_CONFIG_HOME", raising=False)
    monkeypatch.setattr(Path, "home", classmethod(unknown_home))
    config = load_config(Namespace(repo=str(tmp_path), rules="chosen.toml", op_timeout="2"))
    assert config.rules == tmp_path.resolve() / "chosen.toml"
    assert config.op_timeout == 2


@pytest.mark.parametrize("option", ["repo", "rules", "identity"])
def test_config_path_resolution_errors_are_structured(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, option: str
) -> None:
    loop = tmp_path / "loop"
    resolve = Path.resolve

    def resolve_or_loop(path: Path, *, strict: bool = False) -> Path:
        if path == loop:
            raise RuntimeError("fixture: symlink loop")
        return resolve(path, strict=strict)

    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "unused-config"))
    monkeypatch.setattr(Path, "resolve", resolve_or_loop)
    args = {"repo": str(tmp_path), option: str(loop)}
    with pytest.raises(AgesecretsError, match="Cannot resolve agesecrets config path") as exc:
        load_config(Namespace(**args))
    assert exc.value.code == "config"


def test_op_timeout_rejects_integer_overflow(nix_free_repo: Repo) -> None:
    repo = nix_free_repo
    (repo.root / "secrets.toml").write_text("[files]\n")
    repo.user_config(f"op_timeout = {10**400}\n")
    result = repo.cli("status", "--json")
    envelope(result, "status", 2)
    error = json.loads(result.stdout)["error"]
    assert error["code"] == "config"
    assert error["message"] == "op_timeout must be a positive number."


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
