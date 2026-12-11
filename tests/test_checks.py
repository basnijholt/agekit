import json
from collections import Counter
from pathlib import Path
from typing import cast

import pytest

from agesecrets.header import read_header
from agesecrets.recipients import parse_recipient
from tests.support import Repo, envelope

_CLASSIC_TAG = "age1tag1qt8lw0ual6avlwmwatk888yqnmdamm7xfd0wak53ut6elz5c4swx2yqdj4e"
_PQ_TAG = (Path(__file__).parent / "data/tagged-pq.txt").read_text().strip()


def _states(repo: Repo, *options: str, strict: bool = False, code: int = 0) -> dict[str, str]:
    result = repo.cli("status", "--json", *options, *(["--strict"] if strict else []))
    data = envelope(result, "status", code)
    assert set(data) == {"files", "lockfile_active"}
    rows = cast("list[dict[str, str]]", data["files"])
    assert all(set(row) == {"name", "status", "reason"} for row in rows)
    return {row["name"]: row["status"] for row in rows}


@pytest.mark.parametrize("armor", [False, True])
@pytest.mark.parametrize("kind", ["pq", "classic", "ssh-ed25519", "ssh-rsa"])
def test_public_header_agrees_with_real_age_inspect(repo: Repo, kind: str, *, armor: bool) -> None:
    if kind.startswith("ssh-"):
        ssh_key = repo.sandbox / "ssh-fixture"
        repo.run("ssh-keygen", "-q", "-t", kind.removeprefix("ssh-"), "-N", "", "-f", str(ssh_key))
        recipient = ssh_key.with_suffix(".pub").read_text()
    else:
        _, recipient = repo.generate("other", pq=kind == "pq")
    path = repo.encrypt("a.age", b"test plaintext", recipient.strip(), armor=armor)
    header = read_header(path)
    actual = json.loads(repo.run("age-inspect", "--json", str(path)).stdout)
    expected_stanza = {"pq": "mlkem768x25519", "classic": "X25519"}.get(kind, kind)
    assert header.armor is actual["armor"] is armor
    assert list(header.stanza_types) == actual["stanza_types"] == [expected_stanza]
    repo.rules({"a.age": [recipient]}, armor=armor)
    policy = () if kind == "pq" else ("--no-require-pq",)
    assert _states(repo, *policy, strict=True) == {"a.age": "shape_ok"}
    if kind.startswith("ssh-"):
        ssh_other = repo.sandbox / "ssh-other"
        repo.run(
            "ssh-keygen", "-q", "-t", kind.removeprefix("ssh-"), "-N", "", "-f", str(ssh_other)
        )
        repo.rules({"a.age": [ssh_other.with_suffix(".pub").read_text()]}, armor=armor)
        assert _states(repo, *policy) == {"a.age": "stale"}


def test_classical_ciphertext_requires_explicit_opt_out(repo: Repo) -> None:
    key, public = repo.generate("classic", pq=False)
    repo.rules({"a.age": [public]})
    recipients = repo.root / "recipients"
    recipients.mkdir()
    (recipients / "classic.txt").write_text(public)
    (repo.root / ".gitattributes").write_text("*.age diff=age\n")
    repo.run("git", "config", "diff.age.cachetextconv", "false")
    opts = ("a", "--stdin", "--json")
    denied = repo.cli("set", *opts, data=b"fixture")
    envelope(denied, "set", 3)
    assert json.loads(denied.stdout)["error"]["code"] == "non_pq_recipient"
    assert not (repo.root / "a.age").exists()
    envelope(repo.cli("set", *opts, "--no-require-pq", data=b"fixture"), "set", 0)

    for command, flags in (
        ("status", ("--strict",)),
        ("check", ("--identity", str(key))),
        ("doctor", ()),
    ):
        denied = repo.cli(command, "--json", *flags)
        data = envelope(denied, command, 3)
        non_pq_files = {
            w["file"]
            for w in json.loads(denied.stdout)["warnings"]
            if w["code"] == "non_pq_recipient"
        }
        assert non_pq_files == (
            {"a.age", "recipients/classic.txt"} if command == "doctor" else {"a.age"}
        )
        if command != "doctor":
            assert data["files"] == [
                {"name": "a.age", "status": "stale", "reason": "non_pq_stanza"}
            ]
        envelope(repo.cli(command, "--json", "--no-require-pq", *flags), command, 0)

    repo.user_config("require_pq = false\n")
    assert _states(repo, strict=True) == {"a.age": "shape_ok"}
    repo.paths["AGESECRETS_REQUIRE_PQ"] = "true"
    assert _states(repo, strict=True, code=3) == {"a.age": "stale"}
    repo.paths["AGESECRETS_REQUIRE_PQ"] = "false"
    assert _states(repo, strict=True) == {"a.age": "shape_ok"}
    assert _states(repo, "--require-pq", strict=True, code=3) == {"a.age": "stale"}


def test_tagged_pq_recipient_works_with_regular_pq(repo: Repo) -> None:
    # Public recipient examples from https://c2sp.org/age#p-256-tag
    tagged = _PQ_TAG
    assert parse_recipient(tagged).kind == "age1tagpq"
    assert parse_recipient(_CLASSIC_TAG).kind == "age1tag"
    with pytest.raises(ValueError, match="Invalid age recipient"):
        parse_recipient("age1tagpq1n8306u")  # Valid Bech32 checksum, zero decoded bytes.
    repo.rules({"a.age": [repo.public, tagged]})
    recipients = repo.root / "recipients"
    recipients.mkdir()
    (recipients / "regular.txt").write_text(repo.public)
    (recipients / "tagged.txt").write_text(tagged)
    (repo.root / ".gitattributes").write_text("*.age diff=age\n")
    repo.run("git", "config", "diff.age.cachetextconv", "false")
    envelope(repo.cli("set", "a", "--stdin", "--json", data=b"fixture"), "set", 0)
    envelope(repo.cli("doctor", "--json"), "doctor", 0)
    assert _states(repo, strict=True) == {"a.age": "shape_ok"}
    path = repo.root / "a.age"
    inspected = json.loads(repo.run("age-inspect", "--json", str(path)).stdout)
    stanzas = Counter(read_header(path).stanza_types)
    assert stanzas == Counter(inspected["stanza_types"])
    assert stanzas in (
        {"mlkem768x25519": 1, "mlkem768p256tag": 1},
        {"mlkem768x25519": 1, "mlkem768p256tagv2": 1},
    )
    _, classic = repo.generate("classic", pq=False)
    for other in (classic, _CLASSIC_TAG):
        repo.rules({"a.age": [tagged, other]})
        for flags, codes in (
            ((), {"mixed_recipients", "non_pq_recipient"}),
            (("--no-require-pq",), {"mixed_recipients"}),
        ):
            status = repo.cli("status", "--strict", "--json", *flags)
            data = envelope(status, "status", 3)
            assert data["files"] == [
                {"name": "a.age", "status": "stale", "reason": "shape_mismatch"}
            ]
            assert {w["code"] for w in json.loads(status.stdout)["warnings"]} == codes


@pytest.mark.parametrize("suffix", ["", "v2"], ids=["v1", "v2"])
@pytest.mark.parametrize("pq", [False, True], ids=["classical", "pq"])
def test_tagged_header_generations(repo: Repo, suffix: str, *, pq: bool) -> None:
    recipient, kind = (_PQ_TAG, "mlkem768p256tag") if pq else (_CLASSIC_TAG, "p256tag")
    repo.rules({"a.age": [recipient]})
    path = repo.encrypt("a.age", b"fixture", recipient)
    (written,) = read_header(path).stanza_types
    assert written in {kind, f"{kind}v2"}
    # Exercise both spellings even when the installed age writes only one. This
    # fixture is for header inspection, not authenticated decryption.
    stanza = f"{kind}{suffix}"
    path.write_bytes(
        path.read_bytes().replace(f"-> {written} ".encode(), f"-> {stanza} ".encode(), 1)
    )
    assert read_header(path).stanza_types == (stanza,)
    if pq:
        assert _states(repo, strict=True) == {"a.age": "shape_ok"}
    else:
        data = envelope(repo.cli("status", "--strict", "--json"), "status", 3)
        assert data["files"] == [{"name": "a.age", "status": "stale", "reason": "non_pq_stanza"}]
        assert _states(repo, "--no-require-pq", strict=True) == {"a.age": "shape_ok"}


def test_internal_tag_kind_is_not_a_valid_pq_wire_stanza(repo: Repo) -> None:
    path = repo.encrypt("a.age", b"fixture", _PQ_TAG)
    (kind,) = read_header(path).stanza_types
    path.write_bytes(path.read_bytes().replace(f"-> {kind} ".encode(), b"-> age1tagpq ", 1))
    assert read_header(path).stanza_types == ("age1tagpq",)
    repo.rules({"a.age": [_PQ_TAG]})
    (repo.root / ".gitattributes").write_text("*.age diff=age\n")
    repo.run("git", "config", "diff.age.cachetextconv", "false")
    report = repo.cli("doctor", "--json")
    envelope(report, "doctor", 3)
    assert [(w["code"], w["file"]) for w in json.loads(report.stdout)["warnings"] if w["file"]] == [
        ("non_pq_stanza", "a.age")
    ]
    status = repo.cli("status", "--strict", "--json")
    assert envelope(status, "status", 3)["files"] == [
        {"name": "a.age", "status": "stale", "reason": "shape_mismatch"}
    ]


def test_doctor_rejects_classical_ciphertext_until_rekey_migrates_it(repo: Repo) -> None:
    classical_key, classical_public = repo.generate("classical", pq=False)
    path = repo.encrypt("a.age", b"migration fixture", classical_public)
    repo.rules({"a.age": [repo.public]})
    (repo.root / ".gitattributes").write_text("*.age diff=age\n")
    repo.run("git", "config", "diff.age.cachetextconv", "false")
    assert read_header(path).stanza_types == ("X25519",)
    report = repo.cli("doctor", "--json")
    envelope(report, "doctor", 3)
    assert [(w["code"], w["file"]) for w in json.loads(report.stdout)["warnings"] if w["file"]] == [
        ("non_pq_stanza", "a.age")
    ]
    envelope(repo.cli("doctor", "--json", "--no-require-pq"), "doctor", 0)
    envelope(repo.cli("rekey", "--identity", str(classical_key), "--json"), "rekey", 0)
    assert read_header(path).stanza_types == ("mlkem768x25519",)
    envelope(repo.cli("doctor", "--json"), "doctor", 0)
    assert repo.run("age", "-d", "-i", str(repo.key), "a.age").stdout == b"migration fixture"


def test_status_shape_mismatches_orphans_and_grease(repo: Repo) -> None:
    name = "secrets/a.age"
    calls = repo.fake_op()
    path = repo.encrypt(name, b"fixture only")
    original = path.read_bytes()
    footer = original.index(b"\n--- ") + 1
    path.write_bytes(original[:footer] + b"-> fake-grease arg\nAA\n" + original[footer:])
    assert read_header(path).stanza_types == ("mlkem768x25519",)
    repo.rules({name: [repo.public]})
    assert _states(repo) == {name: "shape_ok"}
    assert b"anonymous" in repo.cli("status").stdout
    # The header shape is still valid; only authenticated decryption can reject it.
    checked = repo.cli("check", "--json", "--identity", str(repo.key))
    envelope(checked, "check", 3)
    assert b"undecryptable" in checked.stdout
    assert b"fixture only" not in checked.stdout
    assert not calls.exists()
    path.write_bytes(original)
    _, other = repo.generate("other")
    repo.rules({name: [repo.public, other]})
    assert _states(repo) == {name: "stale"}
    _, classic = repo.generate("classic", pq=False)
    repo.rules({name: [classic]})
    assert _states(repo) == {name: "stale"}
    repo.rules({name: [repo.public]}, armor=True)
    assert _states(repo) == {name: "stale"}
    repo.rules({name: [repo.public], "missing.age": [repo.public]})
    repo.encrypt("orphan.age", b"orphan fixture")
    repo.encrypt("keys/locked.key.age", b"excluded fixture")
    assert _states(repo, strict=True, code=3) == {
        name: "shape_ok",
        "missing.age": "missing",
        "orphan.age": "orphan",
    }
    path.write_bytes(b"truncated age")
    assert _states(repo)[name] == "stale"


def test_lock_catches_same_count_rotation_and_ciphertext_drift(repo: Repo) -> None:
    name = "secrets/a.age"
    _, first = repo.generate("first")
    _, second = repo.generate("second")
    repo.rules({name: [repo.public, first]})
    repo.encrypt(name, b"original", repo.public, first)
    assert _states(repo) == {name: "shape_ok"}
    (repo.root / ".agesecrets.toml").write_text("lockfile = true\n")
    assert _states(repo, strict=True, code=3) == {name: "unverified"}
    assert not (repo.root / "agesecrets.lock.json").exists()
    envelope(repo.cli("set", "a", "--stdin", "--json", data=b"original"), "set", 0)
    assert _states(repo) == {name: "ok"}
    repo.rules({name: [second, repo.public]})
    assert _states(repo) == {name: "stale"}
    planned = repo.cli("rekey", "a", "--stale-only", "--dry-run", "--json")
    assert envelope(planned, "rekey", 0)["changes"] == [
        {"file": name, "before": 2, "after": 2, "added": 1, "removed": 1}
    ]
    changed = repo.cli("rekey", "a", "--stale-only", "--identity", str(repo.key))
    assert (changed.returncode, changed.stdout, changed.stderr) == (
        0,
        b"Wrote secrets/a.age (recipients: +1 -1)\n",
        b"",
    )
    unchanged = repo.cli("rekey", "a", "--dry-run")
    assert unchanged.stdout == b"Would write secrets/a.age (recipients unchanged, 2)\n"
    assert _states(repo) == {name: "ok"}
    repo.rules({name: [repo.public, second]})
    assert _states(repo) == {name: "ok"}
    repo.encrypt(name, b"ciphertext changed", repo.public, second)
    assert _states(repo) == {name: "unverified"}
    opts = ("--json", "--identity", str(repo.key))
    envelope(repo.cli("verify", *opts), "check", 0)
    envelope(repo.cli("check", "--strict", *opts), "check", 3)
    (repo.root / "agesecrets.lock.json").write_text('{"version":true,"files":{}}')
    envelope(repo.cli("status", "--json"), "status", 2)


def test_lock_distinguishes_same_name_in_root_and_nested_rules(repo: Repo) -> None:
    name = "token.age"
    nested = repo.root / "nested"
    nested.mkdir()
    rules = nested / "secrets.nix"
    repo.rules({name: [repo.public]})
    repo.rules({name: [repo.public]}, path=rules)
    options = ("--rules", str(rules))
    for flags in [("--write-lock",), options]:
        envelope(repo.cli("set", name, "--stdin", "--json", *flags, data=b"fixture"), "set", 0)
    assert _states(repo)[name] == "ok"
    assert _states(repo, *options) == {name: "ok"}
    assert json.loads((repo.root / "agesecrets.lock.json").read_bytes())["files"].keys() == {
        name,
        "nested/token.age",
    }


@pytest.mark.parametrize("rotate", [False, True], ids=["same-recipients", "rotated"])
def test_rekey_does_not_report_recipient_deltas_from_mismatched_lock(
    repo: Repo, *, rotate: bool
) -> None:
    repo.rules({"a.age": [repo.public]})
    envelope(repo.cli("set", "a", "--stdin", "--write-lock", "--json", data=b"first"), "set", 0)
    repo.encrypt("a.age", b"not the tracked ciphertext")
    if rotate:
        _, other = repo.generate("replacement")
        repo.rules({"a.age": [other]})
    assert _states(repo) == {"a.age": "unverified"}
    opts = ("rekey", "a", "--dry-run")
    assert repo.cli(*opts).stdout == b"Would write a.age (recipients: 1 -> 1, untracked)\n"
    assert envelope(repo.cli(*opts, "--json"), "rekey", 0)["changes"] == [
        {"file": "a.age", "before": 1, "after": 1, "added": None, "removed": None}
    ]


@pytest.mark.parametrize("tracked_b", [False, True], ids=["missing-entry", "ciphertext-changed"])
def test_stale_rekey_names_skipped_unverified_files(repo: Repo, *, tracked_b: bool) -> None:
    repo.rules({"a.age": [repo.public], "b.age": [repo.public]})
    for name in ("a", "b") if tracked_b else ("a",):
        envelope(
            repo.cli("set", name, "--stdin", "--write-lock", "--json", data=b"tracked"), "set", 0
        )
    b = repo.encrypt("b.age", b"untracked ciphertext")
    before = b.read_bytes()
    calls = repo.fake_op()
    assert _states(repo) == {"a.age": "ok", "b.age": "unverified"}
    args = ("rekey", "--stale-only")
    report = repo.cli(*args, "--json")
    assert envelope(report, "rekey", 0)["files"] == []
    assert json.loads(report.stdout)["warnings"] == [
        {
            "code": "unverified",
            "message": "Skipped unverified ciphertext; run agesecrets rekey without --stale-only.",
            "file": "b.age",
        }
    ]
    text = repo.cli(*args)
    assert text.returncode == 0
    assert b"b.age: Skipped unverified ciphertext" in text.stderr
    assert b"agesecrets rekey without --stale-only" in text.stderr
    assert not calls.exists()
    assert b.read_bytes() == before
    envelope(repo.cli("rekey", "b", "--identity", str(repo.key), "--json"), "rekey", 0)
    assert _states(repo) == {"a.age": "ok", "b.age": "ok"}


@pytest.mark.parametrize("source", ["inherited", "user-config", "empty-cli"])
def test_rekey_requires_explicit_identity_to_retire_old_key(repo: Repo, source: str) -> None:
    repo.rules({"a.age": [repo.public]})
    plaintext = b"rotation fixture"
    wrote = repo.cli("set", "a", "--stdin", "--write-lock", "--json", data=plaintext)
    envelope(wrote, "set", 0)
    ciphertext = repo.root / "a.age"
    lockfile = repo.root / "agesecrets.lock.json"
    before = ciphertext.read_bytes(), lockfile.read_bytes()
    new_key, new_public = repo.generate("replacement")
    repo.rules({"a.age": [new_public]})
    if source == "user-config":
        repo.paths["AGESECRETS_IDENTITY"] = ""
        repo.user_config(f"identity = {json.dumps(str(repo.key))}\n")
    else:
        repo.paths["AGESECRETS_IDENTITY"] = str(repo.key)

    if source == "empty-cli":
        rejected = repo.cli("rekey", "--identity", "", "--json")
        envelope(rejected, "rekey", 2)
        error = json.loads(rejected.stdout)["error"]
        assert error["code"] == "config"
        assert error["message"] == "Expected a nonempty text setting."
    else:
        rejected = repo.cli("rekey", "--json")
        envelope(rejected, "rekey", 4)
        assert json.loads(rejected.stdout)["error"]["code"] == "identity_mismatch"
    assert (ciphertext.read_bytes(), lockfile.read_bytes()) == before

    envelope(repo.cli("rekey", "--identity", str(repo.key), "--json"), "rekey", 0)
    assert repo.run("age", "-d", "-i", str(new_key), "a.age").stdout == plaintext
    assert _states(repo) == {"a.age": "ok"}
    assert lockfile.read_bytes() != before[1]


def test_stale_rekey_warns_before_creating_first_lockfile(repo: Repo) -> None:
    repo.rules({"a.age": [repo.public], "b.age": [repo.public]}, armor=True)
    changed = repo.encrypt("a.age", b"needs armor")
    skipped = repo.encrypt("b.age", b"already armored", armor=True)
    before = changed.read_bytes(), skipped.read_bytes()
    lockfile = repo.root / "agesecrets.lock.json"
    assert not lockfile.exists()
    opts = ("rekey", "--stale-only", "--write-lock", "--identity", str(repo.key), "--json")
    result = repo.cli(*opts)
    assert envelope(result, "rekey", 0)["files"] == ["a.age"]
    assert [(w["code"], w["file"]) for w in json.loads(result.stdout)["warnings"]] == [
        ("no_lockfile", None),
        ("unverified", "b.age"),
    ]
    assert json.loads(lockfile.read_bytes())["files"].keys() == {"a.age"}
    assert changed.read_bytes() != before[0]
    assert skipped.read_bytes() == before[1]
    assert _states(repo) == {"a.age": "ok", "b.age": "unverified"}
    result = repo.cli(*opts)
    assert envelope(result, "rekey", 0)["files"] == []
    assert [(w["code"], w["file"]) for w in json.loads(result.stdout)["warnings"]] == [
        ("unverified", "b.age")
    ]


def test_rules_outside_repo_work_without_lockfile_but_cannot_use_it(repo: Repo) -> None:
    external = repo.sandbox / "external"
    external.mkdir()
    rules_path = external / "secrets.nix"
    repo.rules({"token.age": [repo.public]}, path=rules_path)
    options = ("--rules", str(rules_path))
    envelope(repo.cli("set", "token", "--stdin", "--json", *options, data=b"fixture"), "set", 0)
    assert _states(repo, *options) == {"token.age": "shape_ok"}
    path = external / "token.age"
    before = path.read_bytes()
    result = repo.cli("set", "token", "--stdin", "--write-lock", "--json", *options, data=b"new")
    envelope(result, "set", 2)
    assert json.loads(result.stdout)["error"]["code"] == "lockfile_scope"
    assert path.read_bytes() == before
    assert not (repo.root / "agesecrets.lock.json").exists()
    planned = repo.cli("rekey", "--dry-run", "--json", *options)
    assert envelope(planned, "rekey", 0)["changes"] == [
        {"file": "token.age", "before": 1, "after": 1, "added": None, "removed": None}
    ]
    assert path.read_bytes() == before
    actual = repo.cli("rekey", "--identity", str(repo.key), *options)
    assert actual.returncode == 0, actual.stderr
    assert b"recipients: 1 -> 1, untracked" in actual.stdout
    assert path.read_bytes() != before
    assert repo.run("age", "-d", "-i", str(repo.key), str(path)).stdout == b"fixture"
    assert not (repo.root / "agesecrets.lock.json").exists()
    # Git cannot query attributes of files outside the worktree; isolate the lockfile check.
    repo.rules({}, path=rules_path)
    (repo.root / ".gitattributes").write_text("*.age diff=age\n")
    repo.run("git", "config", "diff.age.cachetextconv", "false")
    result = repo.cli("doctor", "--json", *options)
    envelope(result, "doctor", 0)
    assert "no_lockfile" not in {w["code"] for w in json.loads(result.stdout)["warnings"]}
    (repo.root / "agesecrets.lock.json").write_text('{"version": 1, "files": {}}')
    result = repo.cli("doctor", "--json", *options)
    envelope(result, "doctor", 3)
    assert "lockfile_scope" in {w["code"] for w in json.loads(result.stdout)["warnings"]}


def test_check_json_authenticates_every_file_without_printing_plaintext(repo: Repo) -> None:
    names = ["a.age", "b.age", "c.age"]
    repo.rules({name: [repo.public] for name in names})
    for name in names:
        repo.encrypt(name, b"plaintext fixture canary")
    calls = repo.fake_op()
    good = repo.cli("check", "--json")
    envelope(good, "check", 0)
    assert b"plaintext fixture canary" not in good.stdout + good.stderr
    assert calls.read_bytes() == b"get\n"
    _, foreign = repo.generate("foreign")
    repo.encrypt(names[1], b"not visible", foreign)
    corrupt = repo.root / names[2]
    changed = bytearray(corrupt.read_bytes())
    changed[-1] ^= 1
    corrupt.write_bytes(changed)
    failed = repo.cli("check", "--json")
    envelope(failed, "check", 3)
    assert [w["file"] for w in json.loads(failed.stdout)["warnings"]] == names[1:]
    assert all(w["code"] == "undecryptable" for w in json.loads(failed.stdout)["warnings"])
    assert calls.read_bytes() == b"get\nget\n"
    envelope(repo.cli("check", "--json", "--no-input"), "check", 4)
    assert calls.read_bytes() == b"get\nget\n"


def test_doctor_json_catches_empty_recipients_git_config_and_bad_backup(repo: Repo) -> None:
    repo.rules({"a.age": [repo.public]})
    recipients = repo.root / "recipients"
    recipients.mkdir()
    empty = recipients / "m5.txt"
    empty.touch()
    broken = recipients / "broken.txt"
    broken.write_text("invalid recipient")
    backup = repo.encrypt("keys/bad.key.age", b"not a passphrase backup")
    failed = repo.cli("doctor", "--json")
    envelope(failed, "doctor", 3)
    problems = {w["code"]: w["file"] for w in json.loads(failed.stdout)["warnings"]}
    assert problems == {
        "gitattributes": "a.age",
        "cachetextconv": None,
        "empty_recipient": "recipients/m5.txt",
        "invalid_recipient": "recipients/broken.txt",
        "invalid_backup": None,
        "optional_op": None,
        "no_lockfile": None,
    }
    backup.unlink()
    broken.unlink()
    empty.unlink()
    repo.backup()
    repo.run("git", "config", "diff.age.cachetextconv", "false")
    envelope(repo.cli("doctor", "--json"), "doctor", 0)
    (repo.sandbox / "bin/age").unlink()
    repo.script("age", "print('v1.2.1')")
    envelope(repo.cli("doctor", "--json"), "doctor", 5)
    (repo.sandbox / "bin/age").unlink()
    envelope(repo.cli("doctor", "--json"), "doctor", 5)


def test_doctor_checks_effective_diff_attributes_for_each_rule(repo: Repo) -> None:
    repo.run("git", "config", "diff.age.cachetextconv", "false")
    nested = repo.root / "nested"
    nested.mkdir()
    repo.rules(
        {name: [repo.public] for name in ("token.age", "secret files/a.age", "secret files/b.age")},
        path=nested / "secrets.nix",
    )
    attrs = repo.root / ".gitattributes"
    attrs.write_text('*.age diff=age\n"nested/secret files/**" -diff\n')
    failed = repo.cli("doctor", "--json", cwd=nested)
    envelope(failed, "doctor", 3)
    assert [
        w["file"] for w in json.loads(failed.stdout)["warnings"] if w["code"] == "gitattributes"
    ] == [
        "secret files/a.age",
        "secret files/b.age",
    ]
    (nested / ".gitattributes").write_text("*.age diff=age\n")
    envelope(repo.cli("doctor", "--json", cwd=nested), "doctor", 0)


@pytest.mark.parametrize("rules", [True, False], ids=["rules", "no-rules"])
@pytest.mark.parametrize("kind", ["invalid", "symlink", "missing"])
def test_doctor_checks_lockfile_with_or_without_rules(
    nix_free_repo: Repo, *, rules: bool, kind: str
) -> None:
    repo = nix_free_repo
    (repo.root / ".gitattributes").write_text("*.age diff=age\n")
    repo.run("git", "config", "diff.age.cachetextconv", "false")
    if rules:
        (repo.root / "secrets.toml").write_text("[files]\n")
    lockfile = repo.root / "agesecrets.lock.json"
    if kind == "symlink":
        target = repo.sandbox / "external.json"
        target.write_text('{"version": 1, "files": {}}')
        lockfile.symlink_to(target)
    elif kind == "invalid":
        lockfile.write_text("not a lockfile")
    result = repo.cli("doctor", "--json")
    envelope(result, "doctor", 0 if rules and kind == "missing" else 3)
    issues = {w["code"]: w["file"] for w in json.loads(result.stdout)["warnings"]}
    assert ("missing_rules" in issues) is not rules
    if kind == "missing":
        assert "no_lockfile" in issues
    else:
        assert issues["unsafe_path" if kind == "symlink" else "invalid_lockfile"] == lockfile.name
        assert "no_lockfile" not in issues


def test_doctor_warns_when_lockfile_is_absent(repo: Repo) -> None:
    nested = repo.root / "secrets"
    nested.mkdir()
    rules = nested / "secrets.nix"
    repo.rules({"a.age": [repo.public]}, path=rules)
    (repo.root / ".gitattributes").write_text("*.age diff=age\n")
    repo.run("git", "config", "diff.age.cachetextconv", "false")
    before = repo.cli("doctor", "--json", cwd=nested)
    envelope(before, "doctor", 0)
    assert "no_lockfile" in {w["code"] for w in json.loads(before.stdout)["warnings"]}
    wrote = repo.cli("set", "a", "--write-lock", "--json", "--stdin", data=b"fixture", cwd=nested)
    envelope(wrote, "set", 0)
    assert (repo.root / "agesecrets.lock.json").is_file()
    assert not (nested / "agesecrets.lock.json").exists()
    after = repo.cli("doctor", "--json", cwd=nested)
    envelope(after, "doctor", 0)
    assert "no_lockfile" not in {w["code"] for w in json.loads(after.stdout)["warnings"]}


def test_color_follows_tty_and_no_color(repo: Repo) -> None:
    repo.rules({"a.age": [repo.public, ""]})
    pipes = repo.cli("status")
    assert pipes.returncode == 0
    assert b"\x1b[" not in pipes.stdout + pipes.stderr
    assert b"\x1b[33m" in repo.tty("status").output
    repo.paths["NO_COLOR"] = ""
    assert b"\x1b[" not in repo.tty("status").output


def test_armored_header_accepts_bounded_leading_whitespace_like_age(repo: Repo) -> None:
    name = "a.age"
    repo.rules({name: [repo.public]}, armor=True)
    path = repo.encrypt(name, b"fixture", armor=True)
    ciphertext = path.read_bytes()
    path.write_bytes(b"\n \t\r\n" + ciphertext)
    actual = json.loads(repo.run("age-inspect", "--json", str(path)).stdout)
    assert read_header(path).armor is actual["armor"] is True
    assert list(read_header(path).stanza_types) == actual["stanza_types"]
    assert _states(repo) == {name: "shape_ok"}
    envelope(repo.cli("check", "--identity", str(repo.key), "--json"), "check", 0)
    path.write_bytes(b"\n" * 1025 + ciphertext)
    assert repo.run("age-inspect", "--json", str(path), check=False).returncode != 0
    assert _states(repo) == {name: "stale"}


def test_inspection_uses_configured_personal_paths(repo: Repo) -> None:
    (repo.root / ".agesecrets.toml").write_text(
        'locked_key = "backups/fixture.age"\nrecipient = "public/fixture.txt"\n'
    )
    setup = repo.tty("init", str(repo.key), "--no-op")
    assert (setup.code, setup.prompts) == (0, 2), setup.output
    repo.run("git", "config", "diff.age.cachetextconv", "false")
    repo.rules({"a.age": [repo.public]})
    repo.encrypt("a.age", b"fixture")
    assert _states(repo, strict=True) == {"a.age": "shape_ok"}
    check = repo.tty("check", "--strict", "--no-op")
    assert (check.code, check.prompts) == (0, 1), check.output
    envelope(repo.cli("doctor", "--json"), "doctor", 0)
    (repo.root / "public/fixture.txt").unlink()
    failed = repo.cli("doctor", "--json")
    envelope(failed, "doctor", 3)
    assert ("invalid_recipient", "public/fixture.txt") in {
        (warning["code"], warning["file"]) for warning in json.loads(failed.stdout)["warnings"]
    }


def test_undersized_rsa_recipient_fails_doctor_and_write_preflight(repo: Repo) -> None:
    key = repo.sandbox / "undersized"
    repo.run("ssh-keygen", "-q", "-t", "rsa", "-b", "1024", "-N", "", "-f", str(key))
    repo.rules({"a.age": [key.with_suffix(".pub").read_text()]})
    (repo.root / ".gitattributes").write_text("*.age diff=age\n")
    repo.run("git", "config", "diff.age.cachetextconv", "false")
    failed = repo.cli("doctor", "--json")
    envelope(failed, "doctor", 3)
    assert ("invalid_recipient", "a.age") in {
        (warning["code"], warning["file"]) for warning in json.loads(failed.stdout)["warnings"]
    }
    envelope(repo.cli("set", "a", "--stdin", "--json", data=b"fixture"), "set", 3)
    assert not (repo.root / "a.age").exists()


@pytest.mark.parametrize(
    ("ssh_var", "flags", "op_installed", "warning"),
    [
        pytest.param("SSH_CONNECTION", (), True, "op_skipped_ssh", id="ssh-connection"),
        pytest.param("SSH_TTY", (), True, "op_skipped_ssh", id="ssh-tty"),
        pytest.param("SSH_CONNECTION", ("--op-over-ssh",), True, None, id="override"),
        pytest.param("SSH_CONNECTION", ("--no-op",), True, None, id="no-op"),
        pytest.param(None, (), True, None, id="local"),
        pytest.param("SSH_CONNECTION", (), False, "optional_op", id="missing-op"),
    ],
)
def test_doctor_ssh_1password_warning_is_nonfatal(
    repo: Repo,
    ssh_var: str | None,
    flags: tuple[str, ...],
    warning: str | None,
    *,
    op_installed: bool,
) -> None:
    repo.rules({})
    (repo.root / ".gitattributes").write_text("*.age diff=age\n")
    repo.run("git", "config", "diff.age.cachetextconv", "false")
    calls = repo.fake_op()
    if not op_installed:
        (repo.sandbox / "bin/op").unlink()
    if ssh_var is not None:
        repo.paths[ssh_var] = "fixture"
    result = repo.cli("doctor", "--json", *flags)
    tools = cast("dict[str, bool]", envelope(result, "doctor", 0)["tools"])
    assert tools["op"] is op_installed
    warnings = [w["code"] for w in json.loads(result.stdout)["warnings"]]
    assert warnings == [*([warning] if warning else []), "no_lockfile"]
    text = repo.cli("doctor", *flags)
    assert text.returncode == 0, text.stderr
    if warning == "op_skipped_ssh":
        assert b"SSH session" in text.stderr
        assert b"--op-over-ssh" in text.stderr
    elif warning == "optional_op":
        assert b"not installed" in text.stderr
        assert b"SSH session" not in text.stderr
    else:
        assert b"1Password" not in text.stderr
    assert not calls.exists()
