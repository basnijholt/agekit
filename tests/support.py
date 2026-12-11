"""Helpers for completely synthetic repositories and real terminal interactions."""

import contextlib
import errno
import json
import os
import pty
import re
import select
import signal
import subprocess
import sys
import termios
import time
from dataclasses import dataclass
from pathlib import Path

LAUNCHER = Path(__file__).resolve().parents[1] / "scripts" / "agesecrets"
_PASSPHRASE = b"test-only passphrase for the fixture\n"
_PROMPT = re.compile(rb"(?:Enter|Confirm) passphrase[^\r\n]*:")


@dataclass(frozen=True, slots=True)
class PtyResult:
    code: int
    output: bytes
    prompts: int
    echo_restored: bool


def terminal(  # noqa: C901, PLR0912, PLR0913, PLR0915
    argv: list[str],
    cwd: Path,
    child_env: dict[str, str],
    *,
    answer: bytes = _PASSPHRASE,
    action: tuple[bytes, bytes | signal.Signals] | None = None,
    wait_noecho: bool = False,
) -> PtyResult:
    master, slave = pty.openpty()
    initial_echo = termios.tcgetattr(master)[3] & termios.ECHO
    pid = os.fork()
    if pid == 0:
        try:
            os.close(master)
            os.login_tty(slave)
            os.chdir(cwd)
            signal.pthread_sigmask(signal.SIG_SETMASK, set())
            for sig in (
                signal.SIGINT,
                signal.SIGQUIT,
                signal.SIGTERM,
                signal.SIGHUP,
                signal.SIGTSTP,
                signal.SIGTTIN,
                signal.SIGTTOU,
                signal.SIGPIPE,
            ):
                signal.signal(sig, signal.SIG_DFL)
            os.execvpe(argv[0], argv, child_env)  # noqa: S606
        finally:
            os._exit(127)
    os.close(slave)
    deadline = time.monotonic() + 30
    output = bytearray()
    prompts = cursor = 0
    ended = interrupted = False
    status = None
    echo_deadline = None
    try:
        while time.monotonic() < deadline:
            if not ended and select.select([master], [], [], 0.05)[0]:
                try:
                    data = os.read(master, 65536)
                except OSError as exc:
                    if exc.errno != errno.EIO:
                        raise
                    data = b""  # Linux uses EIO; macOS uses EOF.
                output.extend(data)
                ended = not data
            elif ended:
                time.sleep(0.01)
            if not ended and action is not None and action[0] in output:
                if wait_noecho and termios.tcgetattr(master)[3] & termios.ECHO:
                    if echo_deadline is None:
                        echo_deadline = time.monotonic() + 3
                    elif time.monotonic() >= echo_deadline:
                        raise AssertionError("Passphrase prompt did not disable terminal echo")
                else:
                    response = action[1]
                    action = None
                    if isinstance(response, bytes):
                        os.write(master, response)
                    elif response == signal.SIGINT:
                        os.write(master, b"\x03")
                        interrupted = True
                    else:
                        os.kill(pid, response)
                        interrupted = True
            for match in _PROMPT.finditer(output, cursor):
                cursor = match.end()
                prompts += 1
                if not interrupted and not (wait_noecho and action is not None):
                    os.write(master, answer)
            if status is None:
                completed, child_status = os.waitpid(pid, os.WNOHANG)
                if completed:
                    status = child_status
            if ended and status is not None:
                code = os.waitstatus_to_exitcode(status)
                echo = termios.tcgetattr(master)[3] & termios.ECHO
                return PtyResult(
                    128 - code if code < 0 else code, bytes(output), prompts, echo == initial_echo
                )
        raise AssertionError(f"PTY timed out with {prompts} prompts: {output!r}")
    finally:
        if status is None:
            with contextlib.suppress(ProcessLookupError):
                os.killpg(pid, signal.SIGKILL)
            with contextlib.suppress(ProcessLookupError):
                os.kill(pid, signal.SIGKILL)
            os.waitpid(pid, 0)
        os.close(master)


@dataclass(slots=True)
class Repo:
    root: Path
    sandbox: Path
    paths: dict[str, str]
    key: Path
    public: str

    @property
    def runtime(self) -> Path:
        return Path(self.paths["XDG_RUNTIME_DIR"])

    def user_config(self, text: str) -> Path:
        config_home = Path(self.paths.get("XDG_CONFIG_HOME", "."))
        if not config_home.is_absolute():
            config_home = Path(self.paths["HOME"]) / ".config"
        config = config_home / "agesecrets/config.toml"
        config.parent.mkdir(parents=True, exist_ok=True)
        config.write_text(text)
        return config

    def run(
        self, *args: str, data: bytes | None = None, cwd: Path | None = None, check: bool = True
    ) -> subprocess.CompletedProcess[bytes]:
        return subprocess.run(  # noqa: S603
            args,
            cwd=cwd or self.root,
            env=self.paths,
            input=data,
            stdin=subprocess.DEVNULL if data is None else None,
            capture_output=True,
            start_new_session=True,
            timeout=20,
            check=check,
        )

    def cli(
        self, *args: str, data: bytes | None = None, cwd: Path | None = None
    ) -> subprocess.CompletedProcess[bytes]:
        return self.run("agesecrets", *args, data=data, cwd=cwd, check=False)

    def tty(self, *args: str, answer: bytes = _PASSPHRASE) -> PtyResult:
        return terminal(["agesecrets", *args], self.root, self.paths, answer=answer)

    def script(self, name: str, body: str) -> Path:
        path = self.sandbox / "bin" / name
        assert not path.is_symlink()
        path.write_text(f"#!{sys.executable}\n{body}\n")
        path.chmod(0o700)
        return path

    def generate(self, name: str, *, pq: bool = True) -> tuple[Path, str]:
        key = self.sandbox / f"{name}.key"
        # age 1.4 defaults to PQ, so request classic keys explicitly.
        self.run("age-keygen", "-pq" if pq else "-pq=false", "-o", str(key))
        return key, self.run("age-keygen", "-y", str(key)).stdout.decode().strip()

    def rules(
        self, files: dict[str, list[str]], *, armor: bool = False, path: Path | None = None
    ) -> None:
        rules = {name: {"publicKeys": keys, "armor": armor} for name, keys in files.items()}
        string = json.dumps(json.dumps(rules)).replace("${", "\\${")
        (path or self.root / "secrets.nix").write_text(f"builtins.fromJSON {string}\n")

    def encrypt(self, name: str, data: bytes, *recipients: str, armor: bool = False) -> Path:
        dest = self.root / name
        dest.parent.mkdir(parents=True, exist_ok=True)
        args = ["age", "-a"] if armor else ["age"]
        for recipient in recipients or (self.public,):
            args += ["-r", recipient]
        dest.write_bytes(self.run(*args, data=data).stdout)
        return dest

    def backup(self) -> None:
        result = self.tty("init", str(self.key), "--no-op", "--name", "fixture")
        assert (result.code, result.prompts) == (0, 2), result.output

    def fake_op(self, key: Path | None = None, *, document: str = "age-pq-key") -> Path:
        log = self.sandbox / "op-calls"
        self.script(
            "op",
            f"""from pathlib import Path
import sys
assert sys.argv[1:] == ['document', 'get', '--', {document!r}]
with Path({str(log)!r}).open('a') as stream:
    stream.write('get\\n')
sys.stdout.buffer.write(Path({str(key or self.key)!r}).read_bytes())""",
        )
        return log


def envelope(
    result: subprocess.CompletedProcess[bytes], command: str, code: int
) -> dict[str, object]:
    assert result.returncode == code, (result.stdout, result.stderr)
    assert result.stderr == b""
    body = json.loads(result.stdout)
    assert isinstance(body, dict)
    assert body.keys() == {"schema_version", "command", "ok", "data", "warnings", "error"}
    assert type(body["schema_version"]) is int
    assert body["schema_version"] == 1
    assert body["command"] == command
    assert body["ok"] is (code == 0)
    assert isinstance(body["data"], dict)
    assert isinstance(body["warnings"], list)
    for warning in body["warnings"]:
        assert warning.keys() == {"code", "message", "file"}
        assert isinstance(warning["code"], str)
        assert isinstance(warning["message"], str)
        assert warning["file"] is None or isinstance(warning["file"], str)
    if code == 0:
        assert body["error"] is None
    else:
        assert body["error"].keys() == {"code", "message", "hint"}
        assert isinstance(body["error"]["code"], str)
        assert isinstance(body["error"]["message"], str)
        assert body["error"]["hint"] is None or isinstance(body["error"]["hint"], str)
    data: dict[str, object] = body["data"]
    return data
