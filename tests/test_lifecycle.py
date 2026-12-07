from __future__ import annotations

import contextlib
import os
import signal
import subprocess
import time
from typing import TYPE_CHECKING

import pytest

from tests.support import terminal

if TYPE_CHECKING:
    from pathlib import Path

    from tests.support import Repo


def _kill_recorded_pid(path: Path) -> None:
    if path.exists() and (pid := path.read_text()):
        with contextlib.suppress(ProcessLookupError):
            os.kill(int(pid), signal.SIGKILL)


@pytest.mark.parametrize("sig", [signal.SIGINT, signal.SIGTERM])
@pytest.mark.parametrize("command", ["init", "check"])
def test_passphrase_interruption_restores_terminal_echo(
    repo: Repo, sig: signal.Signals, command: str
) -> None:
    if command == "check":
        repo.backup()
        repo.rules({"a.age": [repo.public]})
        repo.encrypt("a.age", b"fixture")
    before = {path: path.read_bytes() for path in repo.root.rglob("*") if path.is_file()}
    result = terminal(
        ["agekit", "--no-op", command],
        repo.root,
        repo.paths,
        action=(b":", sig),
    )
    assert (result.code, result.prompts) == (128 + sig, 1), result.output
    assert result.echo_restored
    assert not list(repo.runtime.iterdir())
    assert not list((repo.sandbox / "tmp").glob("agekit-init-*"))
    assert before == {path: path.read_bytes() for path in repo.root.rglob("*") if path.is_file()}


@pytest.mark.parametrize(
    ("sig", "ignores_signal"),
    [
        (signal.SIGTERM, False),
        (signal.SIGHUP, False),
        (signal.SIGTERM, True),
    ],
)
def test_exec_cancellation_stops_descendants_before_session_cleanup(
    repo: Repo, sig: signal.Signals, *, ignores_signal: bool
) -> None:
    repo.rules({"a.age": [repo.public]})
    repo.fake_op()
    ready = repo.sandbox / "ready"
    shutdown = repo.sandbox / "shutdown"
    child = repo.script(
        "descendant",
        f"""import os, signal, time
from pathlib import Path
key = Path(os.environ['AGEKIT_IDENTITY'])
def shutdown(signum, frame):
    time.sleep(0.1)
    assert key.is_file()
    Path({str(shutdown)!r}).write_text(str(signum))
    raise SystemExit(0)
signal.signal({int(sig)}, signal.SIG_IGN if {ignores_signal!r} else shutdown)
Path({str(ready)!r}).write_text(str(os.getpid()))
time.sleep(15)""",
    )
    with subprocess.Popen(  # noqa: S603
        ["agekit", "exec", "--", "sh", "-c", '"$1" & wait', "fixture", str(child)],  # noqa: S607
        cwd=repo.root,
        env=repo.paths,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        start_new_session=True,
    ) as process:
        try:
            deadline = time.monotonic() + 5
            while not ready.exists() and process.poll() is None and time.monotonic() < deadline:
                time.sleep(0.02)
            assert ready.exists()
            assert len(list(repo.runtime.iterdir())) == 1
            process.send_signal(sig)
            assert process.communicate(timeout=4) == (b"", b"")
            assert process.returncode == 128 + sig
        except BaseException:
            process.kill()
            _kill_recorded_pid(ready)
            raise
    if ignores_signal:
        assert not shutdown.exists()
    else:
        assert shutdown.read_text() == str(int(sig))
    assert not list(repo.runtime.iterdir())


def test_background_exec_accepts_terminal_input_after_fg(repo: Repo) -> None:
    repo.rules({"a.age": [repo.public]})
    reader_pid = repo.sandbox / "reader-pid"
    runner_pid = repo.sandbox / "runner-pid"
    repo.script(
        "reader",
        f"""import os
from pathlib import Path
Path({str(reader_pid)!r}).write_text(str(os.getpid()))
with open('/dev/tty') as tty:
    assert os.tcgetpgrp(tty.fileno()) != os.getpgrp()
    print('READER_READY', flush=True)
    assert tty.readline() == 'fixture input\\n'
    assert os.tcgetpgrp(tty.fileno()) == os.getpgrp()
print('READER_DONE', flush=True)""",
    )
    # Keep the shell in the foreground until the reader starts in the background.
    script = 'agekit exec --identity "$1" -- reader &\nprintf %s "$!" > "$2"\nread -r _\nfg %1'
    try:
        result = terminal(
            ["sh", "-m", "-c", script, "fixture", str(repo.key), str(runner_pid)],
            repo.root,
            repo.paths,
            action=(b"READER_READY", b"go\nfixture input\n"),
        )
    except BaseException:
        _kill_recorded_pid(reader_pid)
        _kill_recorded_pid(runner_pid)
        raise
    assert (result.code, result.prompts) == (0, 0), result.output
    assert b"READER_DONE" in result.output


def test_git_pager_stops_before_session_cleanup(repo: Repo) -> None:
    name = "a.age"
    repo.rules({name: [repo.public]})
    (repo.root / ".gitattributes").write_text("*.age diff=age\n")
    repo.encrypt(name, b"old fixture\n")
    repo.run("git", "add", ".")
    repo.run("git", "commit", "-qm", "initial")
    repo.encrypt(name, b"new fixture\n")
    repo.fake_op()
    shutdown = repo.sandbox / "pager-shutdown"
    repo.paths["GIT_PAGER"] = str(
        repo.script(
            "pager",
            f"""import os, signal, sys, time
from pathlib import Path
key = Path(os.environ['AGEKIT_TEXTCONV_KEY'])
def stop(signum, frame):
    time.sleep(0.1)
    assert key.is_file()
    Path({str(shutdown)!r}).write_text(str(signum))
    raise SystemExit(0)
signal.signal(signal.SIGTERM, stop)
assert b'+new fixture\\n' in sys.stdin.buffer.read()
print('PAGER_READY', flush=True)
time.sleep(10)""",
        )
    )
    result = terminal(
        ["agekit", "git", "--paginate", "diff"],
        repo.root,
        repo.paths,
        action=(b"PAGER_READY", signal.SIGTERM),
    )
    assert (result.code, result.prompts) == (143, 0), result.output
    assert shutdown.read_text() == str(int(signal.SIGTERM))
    assert not list(repo.runtime.iterdir())
