import errno
import os
import shutil
import signal
import stat
import subprocess
import sys
import time
from pathlib import Path

import pytest

from agesecrets import gitdiff
from agesecrets.cli import main
from agesecrets.errors import AgesecretsError
from tests.support import LAUNCHER, Repo, envelope, terminal


@pytest.fixture
def revision_history(repo: Repo) -> Repo:
    repo.backup()
    _, foreign = repo.generate("foreign")
    name = "secrets/a.age"
    repo.rules({name: [repo.public]})
    (repo.root / ".gitignore").write_text("keys/\n")
    for msg, contents, key in (
        ("foreign", b"hidden from this identity\n", foreign),
        ("readable", b"previous cleartext\n", repo.public),
        ("current", b"current cleartext\n", repo.public),
    ):
        repo.encrypt(name, contents, key)
        repo.run("git", "add", ".")
        repo.run("git", "commit", "-qm", msg)
    repo.encrypt(name, b"working cleartext\n")
    return repo


def test_diff_log_and_launcher_use_one_prompt_and_never_write_notes(revision_history: Repo) -> None:
    repo = revision_history
    assert repo.run("git", "config", "--bool", "diff.age.cachetextconv").stdout == b"true\n"
    opaque = repo.run("git", "diff").stdout
    assert b"working cleartext" not in opaque
    assert b"current cleartext" not in opaque
    diff = repo.tty("diff", "--no-op", "--", "secrets/a.age")
    assert (diff.code, diff.prompts) == (0, 1), diff.output
    assert b"+working cleartext" in diff.output
    assert b"-current cleartext" in diff.output
    log = repo.tty("git", "log", "-p", "--", "secrets/a.age")
    assert (log.code, log.prompts) == (0, 1), log.output
    assert b"+current cleartext" in log.output
    assert b"+previous cleartext" in log.output
    assert b"(not decryptable with current identity)" in log.output
    assert b"hidden from this identity" not in log.output
    assert b"age: error:" not in log.output
    script = terminal([str(LAUNCHER), "--repo", str(repo.root), "diff"], repo.sandbox, repo.paths)
    assert (script.code, script.prompts) == (0, 1), script.output
    assert b"+working cleartext" in script.output
    assert repo.run("git", "notes", "list").stdout == b""
    assert repo.run("git", "for-each-ref", "refs/notes/").stdout == b""
    assert not list(repo.runtime.iterdir())


def test_git_rejects_cache_override_and_suppresses_color_when_piped(revision_history: Repo) -> None:
    repo = revision_history
    opts = ("--identity", str(repo.key))
    for flag in ("-c", "--config-env"):
        blocked = repo.cli(*opts, "git", flag, "Diff.age.CacheTextConv=true", "diff")
        assert blocked.returncode == 2
        assert b"working cleartext" not in blocked.stdout
    assert repo.run("git", "for-each-ref", "refs/notes/").stdout == b""
    repo.run("git", "config", "color.diff", "always")
    for paths in [("secrets/a.age",), ("--", "secrets/a.age")]:
        neutral = repo.cli("diff", *opts, "--color=always", *paths)
        assert neutral.returncode == 0, neutral.stderr
        assert b"+working cleartext" in neutral.stdout
        assert b"\x1b[" not in neutral.stdout
    repo.paths["NO_COLOR"] = "1"
    result = repo.tty("diff", *opts, "--color=always")
    assert (result.code, result.prompts) == (0, 0)
    assert b"\x1b[" not in result.output


@pytest.mark.parametrize("no_color", [False, True], ids=["pipe", "no-color-tty"])
def test_git_diff_with_global_option_suppresses_configured_color(
    revision_history: Repo, *, no_color: bool
) -> None:
    repo = revision_history
    repo.run("git", "config", "color.ui", "always")
    repo.run("git", "config", "color.diff", "always")
    args = ("--identity", str(repo.key), "git", "--no-pager", "diff")
    if no_color:
        repo.paths["NO_COLOR"] = "1"
        result = repo.tty(*args)
        assert (result.code, result.prompts) == (0, 0), result.output
        output = result.output
    else:
        piped = repo.cli(*args)
        assert piped.returncode == 0, piped.stderr
        output = piped.stdout
    assert b"\x1b[" not in output
    assert b"+working cleartext" in output


@pytest.mark.parametrize("pythonpath", ["", "."])
def test_textconv_imports_installed_package_not_checkout(
    revision_history: Repo, pythonpath: str
) -> None:
    repo = revision_history
    package = repo.root / "agesecrets"
    package.mkdir()
    sentinel = repo.sandbox / "checkout-code-ran"
    for module in (
        package / "__init__.py",
        package / "__main__.py",
        repo.root / "sitecustomize.py",
    ):
        module.write_text(
            f"from pathlib import Path\nPath({str(sentinel)!r}).touch()\nraise SystemExit(1)\n"
        )
    # Isolate the outer CLI separately so only Git's child tests inherited PYTHONPATH.
    root = repo.sandbox / "package root: with 'quotes'"
    shutil.copytree(Path(gitdiff.__file__).resolve().parent, root / "agesecrets")
    (root / "argparse.py").write_text(
        f"from pathlib import Path\nPath({str(sentinel)!r}).touch()\n"
    )
    cli = (
        f"import sys; sys.path.append({str(root)!r}); "
        "from agesecrets.cli import main; raise SystemExit(main())"
    )
    repo.paths["PYTHONPATH"] = pythonpath
    for command in [("diff",), ("git", "diff")]:
        result = repo.run(
            sys.executable,
            "-I",
            "-S",
            "-c",
            cli,
            "--identity",
            str(repo.key),
            *command,
            check=False,
        )
        assert result.returncode == 0, result.stderr
        assert b"+working cleartext" in result.stdout
        assert not sentinel.exists()


def test_verbose_git_commit_does_not_unlock_or_display_plaintext(repo: Repo) -> None:
    repo.rules({"a.age": [repo.public]}, armor=True)
    (repo.root / ".gitattributes").write_text("*.age diff=age\n")
    repo.encrypt("a.age", b"original fixture plaintext\n", armor=True)
    repo.run("git", "add", ".")
    repo.run("git", "commit", "-qm", "fixture")
    repo.encrypt("a.age", b"updated fixture plaintext\n", armor=True)
    (repo.root / "note.txt").write_text("normal text diff\n")
    repo.run("git", "add", ".")
    calls = repo.fake_op()
    driver_ran = repo.sandbox / "configured-driver-ran"
    driver = repo.script(
        "configured-driver",
        f"""from pathlib import Path
Path({str(driver_ran)!r}).touch()
print('preconfigured driver fixture plaintext')""",
    )
    repo.run("git", "config", "diff.age.textconv", str(driver))
    repo.paths["AGESECRETS_TEXTCONV_KEY"] = str(repo.key)
    recorded = repo.sandbox / "commit-message"
    repo.paths["GIT_EDITOR"] = str(
        repo.script(
            "editor",
            f"""import os, sys
from pathlib import Path
assert 'AGESECRETS_TEXTCONV_KEY' not in os.environ
Path({str(recorded)!r}).write_bytes(Path(sys.argv[1]).read_bytes())
raise SystemExit(1)""",
        )
    )
    assert repo.cli("git", "commit", "-v").returncode != 0
    assert not driver_ran.exists()
    assert not calls.exists()
    assert not list(repo.runtime.iterdir())
    message = recorded.read_bytes()
    assert message == (repo.root / ".git/COMMIT_EDITMSG").read_bytes()
    assert b"fixture plaintext" not in message
    assert b"+normal text diff" in message
    opts = ("--identity", str(repo.key), "git")
    assert b"+updated fixture plaintext" in repo.cli(*opts, "-C", ".", "diff", "--cached").stdout
    assert b"+original fixture plaintext" in repo.cli(*opts, "--paginate", "show", "HEAD").stdout


@pytest.mark.parametrize(
    "command", [("diff",), ("git", "--namespace", "--", "diff"), ("git", "show"), ("git", "blame")]
)
@pytest.mark.parametrize("flag", ["--output", "--out", "--output="])
def test_git_rejects_output_before_unlock(repo: Repo, command: tuple[str, ...], flag: str) -> None:
    repo.rules({"a.age": [repo.public]})
    calls = repo.fake_op()
    output = repo.sandbox / "plaintext"
    args = (f"{flag}{output}",) if flag.endswith("=") else (flag, str(output))
    result = repo.cli(*command, *args)
    assert result.returncode == 2, result.stderr
    assert b"cannot use --output" in result.stderr
    assert not output.exists()
    assert not calls.exists()
    assert not list(repo.runtime.iterdir())


@pytest.mark.parametrize("command", [("log", "-S", "--"), ("show", "--format=--"), ("diff", "--")])
def test_git_rejects_output_regardless_of_option_separator(
    repo: Repo, command: tuple[str, ...]
) -> None:
    repo.rules({"a.age": [repo.public]})
    calls = repo.fake_op()
    report = repo.cli("git", *command, "--output=leak.txt")
    assert report.returncode == 2
    assert b"cannot use --output" in report.stderr
    assert not calls.exists()
    assert not (repo.root / "leak.txt").exists()
    assert not list(repo.runtime.iterdir())


def test_git_grep_accepts_output_as_search_pattern(repo: Repo) -> None:
    repo.rules({"a.age": [repo.public]})
    (repo.root / "note.txt").write_text("fixture mentions --output\n")
    repo.run("git", "add", "note.txt")
    result = repo.cli("--identity", str(repo.key), "git", "grep", "-e", "--output")
    assert result.returncode == 0, result.stderr
    assert result.stdout == b"note.txt:fixture mentions --output\n"


@pytest.mark.parametrize("command", [("diff",), ("log", "-p", "-1")])
def test_git_honors_explicit_color_config_when_piped(
    revision_history: Repo, command: tuple[str, ...]
) -> None:
    repo = revision_history
    args = ("--identity", str(repo.key), "git", "-c", "color.ui=always", *command)
    result = repo.cli(*args)
    assert result.returncode == 0, result.stderr
    assert b"\x1b[" in result.stdout


def test_git_global_operands_are_not_option_boundaries(revision_history: Repo) -> None:
    repo = revision_history
    opts = ("--identity", str(repo.key), "git", "--namespace", "--")
    path = repo.root / "--fixture"
    path.write_text("normal file named like an option\n")
    repo.run("git", "add", "--", path.name)
    result = repo.cli(*opts, "diff", "--cached", "--", path.name)
    assert result.returncode == 0, result.stderr
    assert b"+normal file named like an option" in result.stdout
    assert repo.cli(*opts, "-c", "diff.age.textconv=ignored", "diff").returncode == 2
    result = repo.cli(*opts, "diff", "--", "secrets/a.age")
    assert result.returncode == 0, result.stderr
    assert b"+working cleartext" in result.stdout


@pytest.mark.parametrize("end", range(3, len("--output") + 1))
def test_git_rejects_abbreviated_output_after_a_potential_operand(end: int) -> None:
    flag = "--output"[:end]
    with pytest.raises(AgesecretsError, match="cannot use --output"):
        gitdiff.parse_git(["--no-index", "--line-prefix", "--", f"{flag}=fixture"], diff=True)


def test_interactive_edit_shows_diff_with_same_unlock(revision_history: Repo) -> None:
    repo = revision_history
    repo.paths["EDITOR"] = str(
        repo.script(
            "editor",
            """import sys
from pathlib import Path
Path(sys.argv[-1]).write_bytes(b'editor cleartext\\n')""",
        )
    )
    result = repo.tty("edit", "a", "--no-op")
    assert (result.code, result.prompts) == (0, 1), result.output
    assert b"-current cleartext" in result.output
    assert b"+editor cleartext" in result.output
    assert repo.run("git", "for-each-ref", "refs/notes/").stdout == b""
    assert not list(repo.runtime.iterdir())


def test_edit_shows_diff_for_output_option_like_filename(nix_free_repo: Repo) -> None:
    repo = nix_free_repo
    name = "--output=fixture.age"
    (repo.root / "secrets.toml").write_text(
        f'[files."{name}"]\nrecipients = [{{ key = "{repo.public}" }}]\n'
    )
    (repo.root / ".gitattributes").write_text("*.age diff=age\n")
    repo.encrypt(name, b"original fixture\n")
    repo.run("git", "add", "--", name, ".gitattributes")
    repo.run("git", "commit", "-qm", "fixture")
    repo.paths["EDITOR"] = str(
        repo.script(
            "editor",
            """import sys
from pathlib import Path
Path(sys.argv[-1]).write_text('edited fixture\\n')""",
        )
    )
    result = repo.tty("edit", "--identity", str(repo.key), "--", name)
    assert (result.code, result.prompts) == (0, 0), result.output
    assert b"-original fixture" in result.output
    assert b"+edited fixture" in result.output
    assert not list(repo.runtime.iterdir())


def test_exec_shares_one_unlock_with_nested_diff_and_check(revision_history: Repo) -> None:
    repo = revision_history
    result = repo.tty(
        "exec", "--", "sh", "-c", "agesecrets --no-input diff && agesecrets --no-input check --json"
    )
    assert (result.code, result.prompts) == (0, 1), result.output
    assert b"+working cleartext" in result.output
    assert b'"command": "check", "ok": true' in result.output
    assert not list(repo.runtime.iterdir())
    child = repo.cli("exec", "--identity", str(repo.key), "--", "sh", "-c", "exit 37")
    assert child.returncode == 37
    setup = repo.cli("exec", "--no-input", "--", "sh", "-c", "exit 37")
    assert setup.returncode == 125
    repo.paths["SHELL"] = str(
        repo.script(
            "shell-child",
            """import os
from pathlib import Path
assert os.environ['AGESECRETS_SESSION'] == '1'
assert Path(os.environ['AGESECRETS_IDENTITY']).is_file()
raise SystemExit(38)""",
        )
    )
    assert repo.cli("shell", "--identity", str(repo.key)).returncode == 38
    assert repo.key.is_file()


def test_wrong_passphrase_and_op_fingerprint_fail_without_changes(repo: Repo) -> None:
    repo.backup()
    name = "secrets/a.age"
    path = repo.encrypt(name, b"untouched")
    repo.rules({name: [repo.public]}, armor=True)
    before = path.read_bytes()
    wrong = repo.tty("rekey", "--json", "--write-lock", answer=b"wrong fixture answer\n")
    assert (wrong.code, wrong.prompts) == (4, 1), wrong.output
    assert b"passphrase_failed" in wrong.output
    assert path.read_bytes() == before
    assert not (repo.root / "agesecrets.lock.json").exists()
    assert not list(repo.runtime.iterdir())
    foreign, _ = repo.generate("foreign")
    calls = repo.fake_op(foreign)
    mismatch = repo.tty("rekey", "--json", "--write-lock")
    assert (mismatch.code, mismatch.prompts) == (4, 0), mismatch.output
    assert b"identity_mismatch" in mismatch.output
    assert calls.read_text() == "get\n"
    assert path.read_bytes() == before
    assert not (repo.root / "agesecrets.lock.json").exists()
    assert not list(repo.runtime.iterdir())


def test_no_input_and_no_tty_fail_before_spawning_age_or_op(repo: Repo) -> None:
    repo.backup()
    name = "a.age"
    repo.rules({name: [repo.public]})
    repo.encrypt(name, b"test payload")
    calls = repo.fake_op()
    age_calls = repo.sandbox / "age-calls"
    (repo.sandbox / "bin/age").unlink()
    repo.script("age", f"from pathlib import Path\nPath({str(age_calls)!r}).touch()")
    start = time.monotonic()
    envelope(repo.cli("--no-input", "check", "--json"), "check", 4)
    assert not calls.exists()
    assert not age_calls.exists()
    envelope(repo.cli("check", "--no-op", "--json"), "check", 4)
    assert not calls.exists()
    assert not age_calls.exists()
    locked = repo.root / "keys/fixture-pq.key.age"
    envelope(repo.cli("check", "--identity", str(locked), "--no-input", "--json"), "check", 4)
    assert not calls.exists()
    assert not age_calls.exists()
    assert time.monotonic() - start < 5
    assert repo.cli("edit", "a").returncode == 4
    assert not list(repo.runtime.iterdir())


def test_op_timeout_kills_entire_group_and_falls_back(repo: Repo) -> None:
    repo.backup()
    repo.rules({"a.age": [repo.public]})
    repo.encrypt("a.age", b"payload")
    launched = repo.sandbox / "op-child-launched"
    leaked = repo.sandbox / "op-child-leaked"
    repo.script(
        "op-child",
        f"""import time
from pathlib import Path
Path({str(launched)!r}).touch()
time.sleep(2)
Path({str(leaked)!r}).touch()""",
    )
    repo.script(
        "op",
        f"""import subprocess
import time
subprocess.Popen([{str(repo.sandbox / "bin/op-child")!r}])
time.sleep(20)""",
    )
    start = time.monotonic()
    result = repo.tty("check", "--op-timeout", "0.75")
    assert (result.code, result.prompts) == (0, 1), result.output
    assert time.monotonic() - start < 6
    assert launched.exists()
    time.sleep(max(0, start + 2.5 - time.monotonic()))
    assert not leaked.exists()
    assert not list(repo.runtime.iterdir())


def test_decrypt_requires_an_explicit_destination_and_preserves_identity(repo: Repo) -> None:
    name = "secrets/nested/a.age"
    repo.rules({name: [repo.public]})
    payload = b"fixture payload\x00\xff"
    repo.encrypt(name, payload)
    key = repo.key.read_bytes()
    assert repo.cli("decrypt", "nested/a").returncode == 2
    options = ("--identity", str(repo.key), "--no-input")
    assert repo.cli("decrypt", "a", "--stdout", "--json", *options).returncode == 2
    explicit = repo.cli(*options, "decrypt", "nested/a", "--stdout")
    assert explicit.returncode == 0
    assert explicit.stdout == payload
    assert not explicit.stderr
    output = repo.sandbox / "plaintext"
    result = repo.cli("decrypt", "a", "-o", str(output), *options)
    assert result.returncode == 0
    assert not result.stdout
    assert output.read_bytes() == payload
    assert stat.S_IMODE(output.stat().st_mode) == 0o600
    assert repo.cli("decrypt", "a", "-o", str(repo.key), *options).returncode == 2
    assert repo.key.read_bytes() == key
    assert not list(repo.runtime.iterdir())
    repo.key.chmod(0o644)
    assert repo.cli("decrypt", "a", "--stdout", *options).returncode == 4


def test_decrypt_file_output_is_no_clobber_and_not_a_managed_path(repo: Repo) -> None:
    repo.backup()
    paths = (repo.encrypt("a.age", b"source"), repo.encrypt("b.age", b"other"))
    backup = repo.root / "keys/fixture-pq.key.age"
    repo.rules({name: [repo.public] for name in ("a.age", "b.age", "missing.age")})
    unrelated = repo.sandbox / "existing"
    unrelated.write_bytes(b"keep me")
    dangling = repo.sandbox / "link"
    dangling.symlink_to(repo.sandbox / "absent")
    calls = repo.fake_op()
    existing = {path: path.read_bytes() for path in (*paths, backup, unrelated, repo.key)}
    for path in (*existing, dangling, repo.root / "missing.age"):
        result = repo.cli("decrypt", "a", "-o", str(path))
        assert result.returncode == 2
        assert not result.stdout
    assert {path: path.read_bytes() for path in existing} == existing
    assert dangling.is_symlink()
    assert not (repo.sandbox / "absent").exists()
    assert not (repo.root / "missing.age").exists()
    assert not calls.exists()


@pytest.mark.parametrize("cross_device", [False, True], ids=["atomic-link", "cross-device"])
def test_decrypt_publishes_from_session_without_clobber(
    nix_free_repo: Repo, monkeypatch: pytest.MonkeyPatch, *, cross_device: bool
) -> None:
    repo = nix_free_repo
    payload = b"synthetic standalone plaintext"
    (repo.root / "secrets.toml").write_text(
        f'[files."a.age"]\nrecipients = [{{ key = "{repo.public}" }}]\n'
    )
    repo.encrypt("a.age", payload)
    for name, value in repo.paths.items():
        monkeypatch.setenv(name, value)
    monkeypatch.setenv("XDG_CONFIG_HOME", str(repo.sandbox / "unused-config"))
    real_link = os.link
    stages: list[Path] = []
    output = repo.sandbox / "output/plaintext"

    def link(stage: Path, dest: Path) -> None:
        stages.append(stage)
        assert dest == output
        assert stage.is_relative_to(repo.runtime)
        assert stage.parent.name.startswith("decrypt")
        assert stage.parent.parent.name.startswith(f"agesecrets-session-{os.getpid()}-")
        assert stage.read_bytes() == payload
        assert stat.S_IMODE(stage.stat().st_mode) == 0o600
        assert not list(dest.parent.iterdir())
        if len(stages) == 2:
            # Another writer wins after the CLI's early no-clobber check.
            dest.write_bytes(b"keep the other writer's file")
        if cross_device:
            raise OSError(errno.EXDEV, "fixture: separate filesystems")
        real_link(stage, dest)

    monkeypatch.setattr(os, "link", link)
    args = [
        "--repo",
        str(repo.root),
        "--identity",
        str(repo.key),
        "decrypt",
        "a",
        "-o",
        str(output),
    ]
    assert main(args) == 0
    assert output.read_bytes() == payload
    assert stat.S_IMODE(output.stat().st_mode) == 0o600
    output.unlink()
    assert main(args) == 2
    assert output.read_bytes() == b"keep the other writer's file"
    assert len(stages) == 2
    assert not list(repo.runtime.iterdir())
    assert list(output.parent.iterdir()) == [output]


def test_key_permissions_and_cleanup_on_success_sigint_and_sigterm(repo: Repo) -> None:
    repo.backup()
    repo.fake_op()
    stale = repo.runtime / "agesecrets-session-2147483647-stale"
    stale.mkdir(mode=0o700)
    (stale / "key").touch(mode=0o600)
    for operation in ("edit", "init", "decrypt"):
        residue = stale / f"{operation}-leftover"
        residue.mkdir(mode=0o700)
        (residue / "plaintext").touch(mode=0o600)
    previous = repo.runtime / f"agesecrets-session-{os.getpid()}-live"
    previous.mkdir(mode=0o700)
    repo.script(
        "probe",
        """import os
import stat
from pathlib import Path
p = Path(os.environ['AGESECRETS_IDENTITY'])
assert stat.S_IMODE(p.stat().st_mode) == 0o600
assert stat.S_IMODE(p.parent.stat().st_mode) == 0o700
assert p.parent.parent == Path(os.environ['XDG_RUNTIME_DIR']).resolve()
assert os.environ['AGESECRETS_SESSION'] == '1'""",
    )
    assert repo.cli("exec", "--", "probe").returncode == 0
    assert set(repo.runtime.iterdir()) == {previous}
    previous.rmdir()
    argv = [
        "agesecrets",
        "exec",
        "--",
        sys.executable,
        "-c",
        "print('READY', flush=True); open('/dev/tty').readline()",
    ]
    interrupted = terminal(argv, repo.root, repo.paths, action=(b"READY", signal.SIGINT))
    assert (interrupted.code, interrupted.prompts) == (130, 0), interrupted.output
    assert not list(repo.runtime.iterdir())
    marker = repo.sandbox / "ready"
    argv[-1] = (
        f"import time; from pathlib import Path; Path({str(marker)!r}).touch(); time.sleep(30)"
    )
    with subprocess.Popen(  # noqa: S603
        argv,
        cwd=repo.root,
        env=repo.paths,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        start_new_session=True,
    ) as process:
        try:
            deadline = time.monotonic() + 5
            while not marker.exists() and process.poll() is None and time.monotonic() < deadline:
                time.sleep(0.02)
            assert marker.exists()
            assert len(list(repo.runtime.iterdir())) == 1
            process.send_signal(signal.SIGTERM)
            assert process.wait(timeout=5) == 143
        finally:
            if process.poll() is None:
                os.killpg(process.pid, signal.SIGKILL)
    assert not list(repo.runtime.iterdir())
    assert repo.key.is_file()


def test_textconv_never_uses_ambient_identity_or_op(repo: Repo) -> None:
    calls = repo.fake_op()
    path = repo.encrypt("a.age", b"fixture payload")
    repo.paths["AGESECRETS_IDENTITY"] = str(repo.key)
    fallback = b"(not decryptable with current identity)\n"
    assert repo.cli("_textconv", str(path)).stdout == fallback
    repo.paths["AGESECRETS_TEXTCONV_KEY"] = str(repo.key)
    assert repo.cli("_textconv", str(path)).stdout == b"fixture payload"
    assert not calls.exists()


@pytest.mark.parametrize("ssh_var", [None, "SSH_CONNECTION", "SSH_TTY"])
def test_exec_1password_defaults_to_local_only(repo: Repo, ssh_var: str | None) -> None:
    repo.backup()
    calls = repo.fake_op()
    if ssh_var is not None:
        repo.paths[ssh_var] = "fixture"
    result = repo.tty("exec", "--", "sh", "-c", "true")
    assert (result.code, result.prompts) == (0, int(ssh_var is not None)), result.output
    assert calls.exists() is (ssh_var is None)


@pytest.mark.parametrize(
    ("flags", "op_env", "user_override", "uses_op"),
    [
        pytest.param(("--op-over-ssh",), None, False, True, id="cli"),
        pytest.param((), "1", False, True, id="environment"),
        pytest.param((), None, True, True, id="user"),
        pytest.param((), "0", True, False, id="environment-over-user"),
        pytest.param(("--op-over-ssh",), "0", False, True, id="cli-over-env"),
        pytest.param(("--no-op", "--op-over-ssh"), None, False, False, id="no-op-over-cli"),
        pytest.param(("--no-op",), "1", False, False, id="no-op-over-env"),
        pytest.param(("--no-op",), None, True, False, id="no-op-over-user"),
    ],
)
def test_exec_ssh_1password_override_precedence(
    repo: Repo,
    flags: tuple[str, ...],
    op_env: str | None,
    *,
    user_override: bool,
    uses_op: bool,
) -> None:
    repo.backup()
    calls = repo.fake_op()
    repo.paths["SSH_CONNECTION"] = "fixture"
    if op_env is not None:
        repo.paths["AGESECRETS_OP_OVER_SSH"] = op_env
    if user_override:
        repo.user_config("op_over_ssh = true\n")
    result = repo.tty(*flags, "exec", "--", "sh", "-c", 'test "$AGESECRETS_SESSION" = 1')
    assert (result.code, result.prompts) == (0, 0 if uses_op else 1), result.output
    if uses_op:
        assert calls.read_text() == "get\n"
    else:
        assert not calls.exists()


@pytest.mark.parametrize("override", [False, True], ids=["default-skip", "cli-override"])
def test_init_ssh_1password_policy(repo: Repo, *, override: bool) -> None:
    calls = repo.sandbox / "op-calls"
    repo.script(
        "op",
        f"""import sys
from pathlib import Path
assert sys.argv[1:3] == ['document', 'create']
Path({str(calls)!r}).touch()""",
    )
    repo.paths["SSH_CONNECTION"] = "fixture"
    flags = ("--op-over-ssh",) if override else ()
    result = repo.tty("init", str(repo.key), "--json", *flags)
    assert (result.code, result.prompts) == (0, 2), result.output
    assert b'"op_document": ' + (b"true" if override else b"false") in result.output
    assert calls.exists() is override
