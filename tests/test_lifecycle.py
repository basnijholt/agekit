from __future__ import annotations

import contextlib
import json
import os
import select
import signal
import subprocess
import time
from typing import TYPE_CHECKING

import pytest

from tests.support import terminal

if TYPE_CHECKING:
    from pathlib import Path

    from tests.support import Repo


def _job_control_shell(script: str, *args: str, interactive: bool = False) -> list[str]:
    # macOS /bin/sh (Bash 3.2) ignores CLI -m with -c.
    return ["sh", "-ic" if interactive else "-c", f"set -m\n{script}", *args]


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
        ["agesecrets", "--no-op", command],
        repo.root,
        repo.paths,
        action=(b":", sig),
        wait_noecho=True,
    )
    assert (result.code, result.prompts) == (128 + sig, 1), result.output
    assert result.echo_restored
    assert not list(repo.runtime.iterdir())
    assert not list((repo.sandbox / "tmp").glob("agesecrets-*"))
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
key = Path(os.environ['AGESECRETS_IDENTITY'])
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
        ["agesecrets", "exec", "--", "sh", "-c", '"$1" & wait', "fixture", str(child)],  # noqa: S607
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


def test_exec_sigint_stops_child_before_session_cleanup_without_tty(repo: Repo) -> None:
    repo.rules({"a.age": [repo.public]})
    repo.fake_op()
    shutdown = repo.sandbox / "exec-interrupted"
    child = repo.script(
        "child",
        f"""import os, signal, time
from pathlib import Path
key = Path(os.environ['AGESECRETS_IDENTITY'])
def stop(signum, frame):
    time.sleep(0.1)
    assert key.is_file()
    Path({str(shutdown)!r}).touch()
    raise SystemExit(0)
signal.signal(signal.SIGINT, stop)
print(os.getpid(), flush=True)
time.sleep(15)""",
    )
    with subprocess.Popen(  # noqa: S603
        [str(repo.sandbox / "bin/agesecrets"), "exec", "--", str(child)],
        cwd=repo.root,
        env=repo.paths,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        start_new_session=True,
    ) as process:
        child_pid = None
        try:
            assert process.stdout is not None
            assert select.select([process.stdout], [], [], 5)[0], "Child did not start"
            child_pid = int(process.stdout.readline())
            assert len(list(repo.runtime.iterdir())) == 1
            os.killpg(process.pid, signal.SIGINT)
            assert process.communicate(timeout=4) == (b"", b"")
            assert process.returncode == 130
        except BaseException:
            process.kill()
            if child_pid is not None:
                with contextlib.suppress(ProcessLookupError):
                    os.kill(child_pid, signal.SIGKILL)
            raise
    assert shutdown.exists()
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
    # Wait for the background job to stop before resuming it with fg.
    # Bash 3.2 only notices stopped jobs in interactive mode.
    script = 'agesecrets exec --identity "$1" -- reader &\nprintf %s "$!" > "$2"\nwait "$!"\nfg %1'
    try:
        result = terminal(
            _job_control_shell(script, "fixture", str(repo.key), str(runner_pid), interactive=True),
            repo.root,
            repo.paths,
            action=(b"READER_READY", b"fixture input\n"),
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
key = Path(os.environ['AGESECRETS_TEXTCONV_KEY'])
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
        ["agesecrets", "git", "--paginate", "diff"],
        repo.root,
        repo.paths,
        action=(b"PAGER_READY", signal.SIGTERM),
    )
    assert (result.code, result.prompts) == (143, 0), result.output
    assert shutdown.read_text() == str(int(signal.SIGTERM))
    assert not list(repo.runtime.iterdir())


def test_git_sigint_stops_git_before_session_cleanup_without_tty(repo: Repo) -> None:
    repo.rules({"a.age": [repo.public]})
    repo.run("git", "commit", "--allow-empty", "-qm", "fixture")
    repo.fake_op()
    shutdown = repo.sandbox / "git-interrupted"
    git = repo.sandbox / "bin/git"
    real_git = git.resolve()
    git.unlink()
    # Run real Git, but report when it has started and observe signal delivery and key lifetime.
    repo.script(
        "git",
        f"""import os, signal, subprocess, sys, time
from pathlib import Path
key = Path(os.environ['AGESECRETS_TEXTCONV_KEY'])
def stop(signum, frame):
    time.sleep(0.1)
    assert key.is_file()
    Path({str(shutdown)!r}).touch()
    raise SystemExit(0)
signal.signal(signal.SIGINT, stop)
git = subprocess.Popen([{str(real_git)!r}, *sys.argv[1:]])
print(os.getpgrp(), flush=True)
raise SystemExit(git.wait())""",
    )
    with subprocess.Popen(  # noqa: S603
        [str(repo.sandbox / "bin/agesecrets"), "git", "log", "--stdin"],
        cwd=repo.root,
        env=repo.paths,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        start_new_session=True,
    ) as process:
        git_group = None
        try:
            assert process.stdout is not None
            assert select.select([process.stdout], [], [], 5)[0], "Git did not start"
            git_group = int(process.stdout.readline())
            assert len(list(repo.runtime.iterdir())) == 1
            # Leave stdin open: neither Git nor its wrapper can finish from EOF.
            os.killpg(process.pid, signal.SIGINT)
            assert process.wait(timeout=4) == 130
            assert shutdown.exists()
            assert select.select([process.stdout], [], [], 4)[0], "Git still holds stdout open"
            assert process.stdout.read(1) == b""
        except BaseException:
            process.kill()
            if git_group is not None:
                with contextlib.suppress(ProcessLookupError, PermissionError):
                    os.killpg(git_group, signal.SIGKILL)
            raise
    assert not list(repo.runtime.iterdir())


def test_editor_terminal_io_stays_out_of_captured_json(repo: Repo) -> None:
    repo.rules({"a.age": [repo.public]})
    repo.encrypt("a.age", b"fixture canary\n")
    repo.paths["EDITOR"] = str(
        repo.script(
            "editor",
            """import os, sys
from pathlib import Path
text = Path(sys.argv[-1]).read_text()
print(text, flush=True)
print(text, file=sys.stderr, flush=True)
assert all(os.isatty(fd) for fd in range(3))""",
        )
    )
    stdout, stderr = repo.sandbox / "stdout", repo.sandbox / "stderr"
    script = 'agesecrets edit a --identity "$1" --json > "$2" 2> "$3"'
    result = terminal(
        ["sh", "-c", script, "fixture", str(repo.key), str(stdout), str(stderr)],
        repo.root,
        repo.paths,
    )
    assert (result.code, result.prompts) == (0, 0), result.output
    assert result.output.count(b"fixture canary") == 2
    assert b"fixture canary" not in stdout.read_bytes()
    assert stderr.read_bytes() == b"warning: Editor may persist plaintext outside the session.\n"
    body = json.loads(stdout.read_bytes())
    assert body["ok"] is True
    assert [w["code"] for w in body["warnings"]] == ["editor_unhardened"]


def test_exec_pipeline_leaves_terminal_with_shell_job(repo: Repo) -> None:
    repo.rules({"a.age": [repo.public]})
    done = repo.sandbox / "consumer-done"
    consumer_pid = repo.sandbox / "consumer-pid"
    repo.script(
        "producer",
        f"""import time
from pathlib import Path
print('producer started', flush=True)
end = time.monotonic() + 4
while not Path({str(done)!r}).exists() and time.monotonic() < end:
    time.sleep(0.02)
assert Path({str(done)!r}).exists()
print('producer finished')""",
    )
    repo.script(
        "consumer",
        f"""import os, sys
from pathlib import Path
Path({str(consumer_pid)!r}).write_text(str(os.getpid()))
assert sys.stdin.readline() == 'producer started\\n'
with open('/dev/tty') as tty:
    print('CONSUMER_READY', flush=True)
    assert tty.readline() == 'fixture input\\n'
Path({str(done)!r}).touch()
assert sys.stdin.readline() == 'producer finished\\n'""",
    )
    try:
        result = terminal(
            _job_control_shell(
                'agesecrets exec --identity "$1" -- producer | consumer', "fixture", str(repo.key)
            ),
            repo.root,
            repo.paths,
            action=(b"CONSUMER_READY", b"fixture input\n"),
        )
    except BaseException:
        _kill_recorded_pid(consumer_pid)
        raise
    assert (result.code, result.prompts) == (0, 0), result.output
    assert done.exists()


def test_exec_pipeline_producer_can_read_terminal_stdin(repo: Repo) -> None:
    repo.rules({"a.age": [repo.public]})
    script = """consumer() { read -r line && [ "$line" = 'fixture input' ]; }
    agesecrets exec --identity "$1" -- sh -c '
        echo PRODUCER_READY >&2
        read -r line && printf "%s\\n" "$line"
    ' | consumer"""
    result = terminal(
        _job_control_shell(script, "fixture", str(repo.key)),
        repo.root,
        repo.paths,
        action=(b"PRODUCER_READY", b"fixture input\n"),
    )
    assert (result.code, result.prompts) == (0, 0), result.output


def test_exec_pipeline_cancellation_does_not_signal_consumer(repo: Repo) -> None:
    repo.rules({"a.age": [repo.public]})
    repo.fake_op()
    repo.script(
        "producer",
        """import os, signal, time
from pathlib import Path
key = Path(os.environ['AGESECRETS_IDENTITY'])
def stop(signum, frame):
    time.sleep(0.1)
    assert key.is_file()
    print('producer stopped', flush=True)
    raise SystemExit(0)
signal.signal(signal.SIGTERM, stop)
os.kill(os.getppid(), signal.SIGTERM)
time.sleep(5)""",
    )
    script = """consumer() { read -r line && [ "$line" = 'producer stopped' ]; }
    agesecrets exec -- producer | consumer"""
    result = terminal(_job_control_shell(script), repo.root, repo.paths)
    assert (result.code, result.prompts) == (0, 0), result.output
    assert not list(repo.runtime.iterdir())
