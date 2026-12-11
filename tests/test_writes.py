import errno
import hashlib
import json
import os
import shutil
import stat
import time
from pathlib import Path

import pytest

from agesecrets.files import replace_files, write_new_file
from tests.support import Repo, envelope

_CANARY = b"synthetic-private-content\x00\xff\n"
_AGE_ATTRIBUTES = b"*.age diff=age\nkeys/*.age -diff\n"


def _decrypt(repo: Repo, name: str, key: Path | None = None) -> bytes:
    return repo.run("age", "-d", "-i", str(key or repo.key), name).stdout


def test_init_two_prompts_and_import_preserves_identity(repo: Repo) -> None:
    original = repo.key.read_bytes()
    repo.backup()
    assert repo.key.read_bytes() == original
    assert (repo.root / "recipients/fixture.txt").read_text() == repo.public + "\n"
    backup = repo.root / "keys/fixture-pq.key.age"
    assert backup.read_bytes().startswith(b"-----BEGIN AGE ENCRYPTED FILE-----\n")
    repo.rules({"secrets/a.age": [repo.public]})
    repo.encrypt("secrets/a.age", b"round trip")
    result = repo.tty("decrypt", "a", "--stdout")
    assert (result.code, result.prompts) == (0, 1)
    assert b"round trip" in result.output
    assert repo.cli("init", "--name", "fixture", "--dry-run").returncode == 2
    result = repo.tty("init", "--name", "other", "--no-op")
    assert (result.code, result.prompts) == (0, 2), result.output
    assert (repo.root / "recipients/other.txt").read_text().startswith("age1pq1")
    assert list(repo.runtime.iterdir()) == []


@pytest.mark.parametrize(
    ("before", "after"),
    [
        pytest.param(None, _AGE_ATTRIBUTES, id="missing"),
        pytest.param(b"", _AGE_ATTRIBUTES, id="empty"),
        pytest.param(b"*.age diff=age\n", _AGE_ATTRIBUTES, id="single-rule"),
        pytest.param(b"*.age diff=age", _AGE_ATTRIBUTES, id="single-rule-no-newline"),
        pytest.param(b"*.age\tdiff=age\n", _AGE_ATTRIBUTES, id="single-rule-with-tab"),
        pytest.param(
            b"# Keep\r\n*.age\tdiff=age\r\nkeys/*.age -diff",
            b"# Keep\r\n*.age\tdiff=age\r\nkeys/*.age -diff",
            id="already-at-end",
        ),
        pytest.param(
            b"*.age\tdiff=age\nkeys/*.age  -diff\n# Keep\r\n\n" + _AGE_ATTRIBUTES,
            b"# Keep\r\n\n" + _AGE_ATTRIBUTES,
            id="earlier-duplicates",
        ),
        pytest.param(
            b"# Keep \r\n" + _AGE_ATTRIBUTES + b"*.age -diff\n\nfoo.age diff=other",
            b"# Keep \r\n*.age -diff\n\nfoo.age diff=other\n" + _AGE_ATTRIBUTES,
            id="move-after-overrides",
        ),
    ],
)
def test_init_merges_gitattributes(repo: Repo, before: bytes | None, after: bytes) -> None:
    attrs = repo.root / ".gitattributes"
    if before is not None:
        attrs.write_bytes(before)
    result = repo.tty("init", str(repo.key), "--no-op", "--yes")
    assert (result.code, result.prompts) == (0, 2), result.output
    assert attrs.read_bytes() == after


@pytest.mark.parametrize("generated", [False, True], ids=["existing", "generated"])
def test_init_op_create_uses_configured_document_and_keeps_key(
    repo: Repo, *, generated: bool
) -> None:
    (repo.root / ".agesecrets.toml").write_text('op_document = "Fixture document"\n')
    repo.script(
        "op",
        f"""import os, sys
from pathlib import Path
assert sys.argv[1:3] == ['document', 'create']
key = Path(sys.argv[3])
assert key.is_file()
if {generated!r}:
    session = key.parent.parent
    assert session.parent == Path({str(repo.runtime)!r}).resolve(), session
    assert session.name.startswith(f'agesecrets-session-{{os.getppid()}}-'), session
assert sys.argv[4:] == ['--title', 'Fixture document', '--file-name', 'fixture-pq.key']
print('synthetic op output must remain private')""",
    )
    existing = repo.key.read_bytes()
    args = () if generated else (str(repo.key),)
    result = repo.tty("init", *args, "--name", "fixture", "--json")
    assert (result.code, result.prompts) == (0, 2), result.output
    assert b"synthetic op output" not in result.output
    assert repo.key.read_bytes() == existing


def test_edit_blocks_classical_ciphertext_before_unlock(nix_free_repo: Repo) -> None:
    repo = nix_free_repo
    old_key, old_public = repo.generate("classical", pq=False)
    path = repo.encrypt("a.age", b"fixture", old_public)
    original = path.read_bytes()
    (repo.root / "secrets.toml").write_text(
        f'[files."a.age"]\nrecipients = [{{ key = "{repo.public}" }}]\n'
    )
    personal = repo.root / "recipient.txt"
    personal.write_text(old_public)
    calls = repo.fake_op(old_key)
    edited = repo.sandbox / "editor-called"
    repo.paths["EDITOR"] = str(
        repo.script("editor", f"from pathlib import Path\nPath({str(edited)!r}).touch()")
    )
    args = ("edit", "a", "--op-over-ssh", "--recipient", personal.name, "--no-diff")
    result = repo.tty(*args, "--json")
    assert (result.code, result.prompts) == (3, 0), result.output
    assert json.loads(result.output)["error"]["code"] == "non_pq_stanza"
    assert not calls.exists()
    assert not edited.exists()
    assert path.read_bytes() == original

    result = repo.tty(*args, "--no-require-pq")
    assert (result.code, result.prompts) == (0, 0), result.output
    assert calls.exists()
    assert edited.exists()
    assert path.read_bytes() == original

    migrated = repo.cli("rekey", "a", "--identity", str(old_key), "--json")
    envelope(migrated, "rekey", 0)
    assert path.read_bytes() != original
    assert _decrypt(repo, "a.age") == b"fixture"


def test_init_op_create_timeout_kills_process_group(repo: Repo) -> None:
    ready, leaked = repo.sandbox / "op-child-ready", repo.sandbox / "op-child-leaked"
    child = repo.script(
        "op-child",
        f"""import time
from pathlib import Path
Path({str(ready)!r}).touch()
time.sleep(2)
Path({str(leaked)!r}).touch()""",
    )
    repo.script(
        "op",
        f"""import subprocess, time
subprocess.Popen([{str(child)!r}])
time.sleep(20)""",
    )
    result = repo.tty("init", str(repo.key), "--op-timeout", "0.75", "--json")
    assert (result.code, result.prompts) == (4, 2), result.output
    assert b'"code": "op_create_failed"' in result.output
    assert ready.exists()
    time.sleep(2)
    assert not leaked.exists()
    assert not list(repo.runtime.iterdir())
    assert not (repo.root / "keys").exists()


def test_init_rejects_nonprivate_import(repo: Repo) -> None:
    repo.key.chmod(0o644)
    result = repo.cli("init", str(repo.key), "--json")
    envelope(result, "init", 4)
    assert json.loads(result.stdout)["error"]["code"] == "identity_permissions"


def test_init_rejects_symlink_to_private_import(repo: Repo) -> None:
    alias = repo.sandbox / "link.key"
    alias.symlink_to(repo.key)
    before = repo.key.read_bytes()
    result = repo.cli("init", str(alias), "--dry-run", "--json")
    envelope(result, "init", 4)
    assert json.loads(result.stdout)["error"]["code"] == "identity_permissions"
    assert alias.is_symlink()
    assert repo.key.read_bytes() == before


def test_public_replacements_respect_umask_and_sync(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    synced: list[tuple[str, int]] = []

    def fsync(fd: int) -> None:
        info = os.fstat(fd)
        if stat.S_ISDIR(info.st_mode):
            synced.append(("dir", info.st_ino))
        else:
            synced.append(("file", info.st_size))

    monkeypatch.setattr(os, "fsync", fsync)
    a, b, private = (tmp_path / name for name in ("a", "b", "private"))
    staging = tmp_path / "staging"
    staging.mkdir(mode=0o700)
    previous = os.umask(0o022)
    try:
        replace_files({a: b"a", b: b"bb"})
        write_new_file(private, b"private", staging_dir=staging)
        assert os.umask(0o022) == 0o022
    finally:
        os.umask(previous)
    assert [stat.S_IMODE(path.stat().st_mode) for path in (a, b, private)] == [0o644, 0o644, 0o600]
    assert synced == [("file", 1), ("file", 2), ("dir", tmp_path.stat().st_ino), ("file", 7)]


def test_cross_device_output_cleans_up_after_fsync_failure(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    staging = tmp_path / "staging"
    staging.mkdir(mode=0o700)
    dest = tmp_path / "out" / "plaintext"
    actual_fsync = os.fsync

    def cross_device(_stage: Path, _dest: Path) -> None:
        raise OSError(errno.EXDEV, "fixture: separate filesystems")

    def fail_after_create(fd: int) -> None:
        if dest.exists():
            assert dest.read_bytes() == _CANARY
            raise OSError(errno.EIO, "fixture: destination fsync failed")
        actual_fsync(fd)

    monkeypatch.setattr(os, "link", cross_device)
    monkeypatch.setattr(os, "fsync", fail_after_create)
    with pytest.raises(OSError, match="destination fsync failed") as exc:
        write_new_file(dest, _CANARY, staging_dir=staging)
    assert exc.value.errno == errno.EIO
    assert not dest.exists()
    assert not list(staging.iterdir())
    assert not list(dest.parent.iterdir())
    monkeypatch.setattr(os, "fsync", actual_fsync)
    write_new_file(dest, _CANARY, staging_dir=staging)
    assert dest.read_bytes() == _CANARY
    assert stat.S_IMODE(dest.stat().st_mode) == 0o600


@pytest.mark.parametrize("number", [errno.EINVAL, errno.ENOTSUP, errno.EIO])
def test_directory_fsync_only_ignores_unsupported_errors(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, number: int
) -> None:
    def fsync(fd: int) -> None:
        if stat.S_ISDIR(os.fstat(fd).st_mode):
            raise OSError(number, "fixture: failed directory fsync")

    monkeypatch.setattr(os, "fsync", fsync)
    target = tmp_path / "ciphertext.age"
    if number == errno.EIO:
        with pytest.raises(OSError, match="failed directory fsync") as exc:
            replace_files({target: b"encrypted fixture"})
        assert exc.value.errno == number
    else:
        replace_files({target: b"encrypted fixture"})
    assert list(tmp_path.iterdir()) == [target]


def test_set_all_input_modes_never_unlock_or_echo_plaintext(repo: Repo) -> None:
    calls = repo.fake_op()
    filenames = [f"secrets/{c}.age" for c in "abcd"]
    repo.rules({name: [repo.public] for name in filenames}, armor=True)
    source = repo.sandbox / "input"
    source.write_bytes(_CANARY)
    tty = repo.tty("set", "b", "--from-file", str(source), "--json")
    assert (tty.code, tty.prompts) == (0, 0), tty.output
    assert _CANARY not in tty.output
    assert not (repo.root / "agesecrets.lock.json").exists()
    invoked = [
        (("--no-input", "set", "a", "--stdin"), _CANARY),
        (("set", "--entry", f"b={source}", "--entry", f"c={source}", "--write-lock"), None),
        (("set", "--batch-json", "-"), b'[{"name":"d","text":"fixture canary"}]'),
    ]
    for args, data in invoked:
        result = repo.cli(*args, "--json", data=data)
        envelope(result, "set", 0)
        assert b"canary" not in result.stdout + result.stderr
        assert b"synthetic-private-content" not in result.stdout + result.stderr
    assert not calls.exists()
    assert [_decrypt(repo, name) for name in filenames] == [_CANARY] * 3 + [b"fixture canary"]
    lock_bytes = (repo.root / "agesecrets.lock.json").read_bytes()
    assert b"canary" not in lock_bytes
    assert b"synthetic-private-content" not in lock_bytes
    lock = json.loads(lock_bytes)
    assert lock.keys() == {"version", "files"}
    assert lock["version"] == 1
    entry = lock["files"][filenames[1]]
    assert entry == {
        "ciphertext_sha256": hashlib.sha256((repo.root / filenames[1]).read_bytes()).hexdigest(),
        "armor": True,
        "recipients": [hashlib.sha256(repo.public.encode()).hexdigest()[:16]],
    }


def test_batch_preflight_and_empty_recipient_opt_in(repo: Repo) -> None:
    valid, empty = "secrets/a.age", "secrets/b.age"
    path = repo.encrypt(valid, b"old bytes")
    before = path.read_bytes()
    recipients = repo.root / "recipients"
    recipients.mkdir()
    (recipients / "m5.txt").touch()
    (repo.root / "secrets.nix").write_text(
        f'{{ "{valid}".publicKeys = [ "{repo.public}" ]; '
        f'"{empty}".publicKeys = [ "{repo.public}" (builtins.readFile ./recipients/m5.txt) ]; }}'
    )
    payload = b'[{"name":"a","text":"new a"},{"name":"b","text":"new b"}]'
    envelope(repo.cli("set", "--batch-json", "-", "--json", data=payload), "set", 3)
    assert path.read_bytes() == before
    assert not (repo.root / empty).exists()
    envelope(
        repo.cli("set", "--batch-json", "-", "--skip-empty-recipients", "--json", data=payload),
        "set",
        0,
    )
    assert _decrypt(repo, valid) == b"new a"
    assert _decrypt(repo, empty) == b"new b"
    repo.rules({empty: [""]})
    assert repo.cli("set", "b", "--stdin", "--skip-empty-recipients", data=b"no").returncode == 3


@pytest.mark.parametrize("options", [(), ("--dry-run",)], ids=["write", "dry-run"])
def test_batch_preflight_rejects_overlapping_targets(repo: Repo, options: tuple[str, ...]) -> None:
    names = ("existing.age", "bundle.age", "bundle.age/child.age")
    repo.rules({name: [repo.public] for name in names})
    existing = repo.encrypt(names[0], b"old fixture")
    before = existing.read_bytes()
    payload = json.dumps([{"name": name, "text": "new fixture"} for name in names]).encode()
    result = repo.cli("set", "--batch-json", "-", "--json", *options, data=payload)
    assert existing.read_bytes() == before
    assert not (repo.root / "bundle.age").exists()
    envelope(result, "set", 2)
    assert json.loads(result.stdout)["error"]["code"] == "unsafe_target"


def test_batch_rejects_lockfile_overlap_before_replacing_targets(repo: Repo) -> None:
    names = ("existing.age", "agesecrets.lock.json/child.age")
    repo.rules({name: [repo.public] for name in names})
    existing = repo.encrypt(names[0], b"old fixture")
    before = existing.read_bytes()
    payload = json.dumps([{"name": name, "text": "new fixture"} for name in names]).encode()
    result = repo.cli("set", "--batch-json", "-", "--json", "--write-lock", data=payload)
    assert existing.read_bytes() == before
    assert not (repo.root / "agesecrets.lock.json").exists()
    envelope(result, "set", 2)
    assert json.loads(result.stdout)["error"]["code"] == "unsafe_target"


@pytest.mark.parametrize(
    "problem", ["malformed", "checksum", "newline", "duplicate", "mix", "not_list"]
)
def test_invalid_recipients_block_writes_even_with_skip(repo: Repo, problem: str) -> None:
    name = "secrets/a.age"
    if problem == "not_list":
        (repo.root / "secrets.nix").write_text(f'{{ "{name}" = {{ }}; }}')
    else:
        _, classic = repo.generate("classic", pq=False)
        bad = {
            "malformed": "age1pq1invalid",
            "checksum": repo.public[:-1] + ("q" if repo.public[-1] != "q" else "p"),
            "newline": repo.public[:50] + "\n" + repo.public[50:],
            "duplicate": f"  {repo.public.upper()}  ",
            "mix": classic,
        }
        repo.rules({name: [repo.public, bad[problem]]})
    assert (
        repo.cli("set", "a", "--skip-empty-recipients", "--stdin", data=b"not written").returncode
        == 3
    )
    assert not (repo.root / name).exists()


def test_multi_edit_one_prompt_and_op_edit_zero_prompts(repo: Repo) -> None:
    repo.backup()
    files = {f"secrets/{c}.age": [repo.public] for c in "abc"}
    repo.rules(files)
    for name in files:
        repo.encrypt(name, b"original")
    repo.paths["EDITOR"] = str(
        repo.script(
            "vim",
            """import stat
import sys
from pathlib import Path
assert sys.argv[1:-1] == [
    '-u', 'NONE', '-n', '-i', 'NONE', '--cmd',
    'set nobackup nowritebackup noundofile noswapfile nomodeline',
]
p = Path(sys.argv[-1])
assert stat.S_IMODE(p.stat().st_mode) == 0o600 and stat.S_IMODE(p.parent.stat().st_mode) == 0o700
p.write_bytes(p.read_bytes() + b' edited')""",
        )
    )
    result = repo.tty("edit", "a", "b", "c", "--no-op", "--no-diff")
    assert (result.code, result.prompts) == (0, 1), result.output
    assert [_decrypt(repo, name) for name in files] == [b"original edited"] * 3
    calls = repo.fake_op()
    result = repo.tty("edit", "a", "b", "c", "--json")
    assert (result.code, result.prompts) == (0, 0), result.output
    assert calls.read_text() == "get\n"
    assert b"original" not in result.output
    assert [_decrypt(repo, name) for name in files] == [b"original edited edited"] * 3
    assert not list(repo.runtime.iterdir())


@pytest.mark.parametrize("editor", ["custom-editor", "vi", "vim", "nvim"])
def test_edit_buffers_use_private_session_and_warn_for_custom_editor(
    repo: Repo, editor: str
) -> None:
    names = ("a.age", "b.age")
    repo.rules({name: [repo.public] for name in names})
    repo.paths["EDITOR"] = str(
        repo.script(
            editor,
            """import os, sys
from pathlib import Path
p = Path(sys.argv[-1])
assert p.parent.name.startswith('edit-')
session = p.parent.parent
assert session.name.startswith(f'agesecrets-session-{os.getppid()}-')
assert session.parent == Path(os.environ['XDG_RUNTIME_DIR']).resolve()
print('fixture editor started', flush=True)
p.write_bytes(b'edited fixture')""",
        )
    )
    result = repo.tty("edit", *names, "--identity", str(repo.key), "--json")
    assert (result.code, result.prompts) == (0, 0), result.output
    warning = b"Editor may persist plaintext outside the session."
    if editor == "custom-editor":
        assert result.output.index(warning) < result.output.index(b"fixture editor started")
    else:
        assert warning not in result.output
    assert [w["code"] for w in json.loads(result.output.splitlines()[-1])["warnings"]] == (
        ["editor_unhardened"] if editor == "custom-editor" else []
    )
    assert [_decrypt(repo, name) for name in names] == [b"edited fixture"] * len(names)
    assert not list(repo.runtime.iterdir())


def test_edits_skip_unchanged_aborted_and_removed_files(repo: Repo) -> None:
    files = {f"secrets/{c}.age": [repo.public] for c in "abc"}
    repo.rules(files)
    for name in files:
        repo.encrypt(name, b"original")
    before = {name: (repo.root / name).read_bytes() for name in files}
    repo.paths["EDITOR"] = str(
        repo.script(
            "editor",
            """import sys
from pathlib import Path
p = Path(sys.argv[-1])
if p.name == 'b':
    p.write_bytes(b'aborted')
    raise SystemExit(6)
if p.name == 'c':
    p.unlink()""",
        )
    )
    result = repo.tty("edit", "a", "b", "c", "--identity", str(repo.key), "--json")
    assert (result.code, result.prompts) == (0, 0), result.output
    assert [w["code"] for w in json.loads(result.output.splitlines()[-1])["warnings"]] == [
        "editor_unhardened",
        "editor_aborted",
        "editor_aborted",
    ]
    assert before == {name: (repo.root / name).read_bytes() for name in files}


def test_rekey_six_files_one_prompt_and_recipient_rotation(repo: Repo) -> None:
    repo.backup()
    removed_key, removed = repo.generate("removed")
    hosts = [repo.generate(f"host-{i}") for i in range(2)]
    names = [f"secrets/{i}.age" for i in range(6)]
    for name in names:
        repo.encrypt(name, _CANARY, repo.public, removed)
    repo.rules(
        {name: [repo.public, *(public for _, public in hosts)] for name in [*names, "missing.age"]},
        armor=True,
    )
    result = repo.tty("rekey", "--all", "--json", "--write-lock")
    assert (result.code, result.prompts) == (0, 1), result.output
    assert json.loads(b"{" + result.output.split(b"{", 1)[1])["data"]["missing"] == ["missing.age"]
    for name in names:
        for key, _ in hosts:
            assert _decrypt(repo, name, key) == _CANARY
        after = repo.run("age", "-d", "-i", str(removed_key), name, check=False)
        assert after.returncode != 0
        assert not after.stdout
    assert not list(repo.runtime.iterdir())


def test_rekey_without_lockfile_reports_untracked_counts_and_warns_on_stale_only(
    repo: Repo,
) -> None:
    _, first = repo.generate("first")
    _, second = repo.generate("second")
    repo.encrypt("a.age", b"fixture", repo.public, first)
    repo.rules({"a.age": [repo.public, second]})
    stale = repo.cli("rekey", "--stale-only", "--json")
    assert envelope(stale, "rekey", 0) == {
        "files": [],
        "dry_run": False,
        "missing": [],
        "changes": [],
    }
    assert [(w["code"], w["file"]) for w in json.loads(stale.stdout)["warnings"]] == [
        ("no_lockfile", None),
    ]

    planned = repo.cli("rekey", "--dry-run", "--json")
    assert envelope(planned, "rekey", 0)["changes"] == [
        {"file": "a.age", "before": 2, "after": 2, "added": None, "removed": None}
    ]
    actual = repo.cli("rekey", "--identity", str(repo.key))
    assert (actual.returncode, actual.stdout, actual.stderr) == (
        0,
        b"Wrote a.age (recipients: 2 -> 2, untracked)\n",
        b"",
    )


def test_rekey_decrypts_every_target_before_any_write(repo: Repo) -> None:
    _, foreign = repo.generate("foreign")
    files = ["secrets/a.age", "secrets/b.age"]
    before = [repo.encrypt(files[0], _CANARY), repo.encrypt(files[1], _CANARY, foreign)]
    snapshots = [path.read_bytes() for path in before]
    repo.rules({name: [repo.public] for name in files})
    result = repo.cli("rekey", "--identity", str(repo.key), "--write-lock", "--json")
    envelope(result, "rekey", 3)
    assert snapshots == [path.read_bytes() for path in before]
    assert not (repo.root / "agesecrets.lock.json").exists()
    assert not list(repo.runtime.iterdir())
    assert repo.key.is_file()


def test_dry_run_never_modifies_files_or_unlocks(repo: Repo) -> None:
    repo.rules({"a.age": [repo.public], "secrets/b.age": [repo.public]})
    repo.encrypt("a.age", _CANARY)
    calls = repo.fake_op()

    def snapshot() -> dict[Path, bytes | None]:
        return {p: p.read_bytes() if p.is_file() else None for p in repo.root.rglob("*")}

    before = snapshot()
    for args, data in (
        (("init",), None),
        (("edit", "b"), None),
        (("rekey",), None),
        (("set", "b", "--stdin"), _CANARY),
    ):
        envelope(
            repo.cli(*args, "--no-input", "--dry-run", "--write-lock", "--json", data=data),
            args[0],
            0,
        )
        assert snapshot() == before
    assert not calls.exists()
    assert not list(repo.runtime.iterdir())


@pytest.mark.parametrize("source", ["toml", "environment"])
def test_init_uses_configured_name_for_later_unlock(repo: Repo, source: str) -> None:
    config = repo.root / ".agesecrets.toml"
    config.write_text('name = "toml-fixture"\n')
    name = "toml-fixture"
    if source == "environment":
        name = "env-fixture"
        repo.paths["AGESECRETS_NAME"] = name
    result = repo.tty("init", str(repo.key), "--no-op")
    assert (result.code, result.prompts) == (0, 2), result.output
    assert (repo.root / f"recipients/{name}.txt").read_text().strip() == repo.public
    assert (repo.root / f"keys/{name}-pq.key.age").is_file()
    assert not (repo.root / "recipients/personal.txt").exists()
    repo.rules({"a.age": [repo.public]})
    repo.encrypt("a.age", _CANARY)
    check = repo.tty("check", "--no-op")
    assert (check.code, check.prompts) == (0, 1), check.output


@pytest.mark.parametrize("editor", ["vim", "nvim"])
def test_vim_family_edit_disables_user_config_persistence(repo: Repo, editor: str) -> None:
    executable = shutil.which(editor)
    if executable is None:
        pytest.skip(f"{editor} not installed")
    (repo.sandbox / "bin" / editor).symlink_to(Path(executable).absolute())
    startup = Path(repo.paths["HOME"]) / (".vimrc" if editor == "vim" else ".config/nvim/init.vim")
    startup.parent.mkdir(parents=True, exist_ok=True)
    state = repo.sandbox / "editor-state"
    state.mkdir()
    startup.write_text(f"set undofile backup\nset undodir={state}// backupdir={state}//\n")
    repo.paths["EDITOR"] = f"{editor} -e -c \"call setline(1, 'updated fixture')\" -c wq"
    repo.rules({"a.age": [repo.public]})
    repo.encrypt("a.age", b"old fixture\n")
    result = repo.tty("edit", "a", "--identity", str(repo.key), "--no-diff")
    assert (result.code, result.prompts) == (0, 0), result.output
    assert _decrypt(repo, "a.age") == b"updated fixture\n"
    assert not list(state.iterdir())


def test_edit_decrypts_every_target_before_launching_editor(repo: Repo) -> None:
    _, foreign = repo.generate("foreign")
    repo.rules({name: [repo.public] for name in ("a.age", "b.age")})
    repo.encrypt("a.age", _CANARY)
    repo.encrypt("b.age", _CANARY, foreign)
    called = repo.sandbox / "editor-called"
    repo.paths["EDITOR"] = str(
        repo.script("editor", f"from pathlib import Path\nPath({str(called)!r}).touch()")
    )
    result = repo.tty("edit", "a", "b", "--identity", str(repo.key), "--no-diff")
    assert result.code == 3, result.output
    assert not called.exists()
