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
    from tests.support import Repo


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
        interrupt=(b":", sig),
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
            if ready.exists() and (pid := ready.read_text()):
                with contextlib.suppress(ProcessLookupError):
                    os.kill(int(pid), signal.SIGKILL)
            raise
    if ignores_signal:
        assert not shutdown.exists()
    else:
        assert shutdown.read_text() == str(int(sig))
    assert not list(repo.runtime.iterdir())
