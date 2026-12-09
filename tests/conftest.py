import os
import shutil
import sys
from pathlib import Path

import pytest

from tests.support import Repo


def _repo(tmp_path: Path, *, with_nix: bool) -> Repo:
    root = tmp_path / "repo"
    root.mkdir()
    paths = {}
    for variable, name in (("HOME", "home"), ("TMPDIR", "tmp"), ("XDG_RUNTIME_DIR", "runtime")):
        directory = tmp_path / name
        directory.mkdir(mode=0o700)
        paths[variable] = str(directory)
    git_config = Path(paths["HOME"]) / ".gitconfig"
    git_config.write_text('[diff "age"]\n  cachetextconv = true\n')
    directory = tmp_path / "bin"
    directory.mkdir()
    tools = ("age", "age-keygen", "age-inspect", "git", "sh", "ssh-keygen", "uv")
    nix_tools = ("nix-instantiate", "nix") if with_nix else ()
    for tool in (*tools, *nix_tools):
        source = shutil.which(tool)
        if source is None:
            if tool in nix_tools:
                continue
            pytest.fail(f"Integration tests require {tool}")
        (directory / tool).symlink_to(Path(source).absolute())
    if with_nix and not any((directory / tool).exists() for tool in nix_tools):
        pytest.fail("Integration tests require Nix")
    paths.update(
        PATH=str(directory),
        GIT_CONFIG_NOSYSTEM="1",
        GIT_CONFIG_GLOBAL=str(git_config),
        GIT_CONFIG_SYSTEM="/dev/null",
        GIT_AUTHOR_NAME="Fixture",
        GIT_AUTHOR_EMAIL="fixture@example.test",
        GIT_COMMITTER_NAME="Fixture",
        GIT_COMMITTER_EMAIL="fixture@example.test",
        GIT_PAGER="cat",
        GIT_ATTR_NOSYSTEM="1",
        TERM="dumb",
        LC_ALL="C",
        UV_PYTHON=sys.executable,
    )
    # Keep subprocess coverage without inheriting the rest of the caller environment.
    if (coverage := os.getenv("COVERAGE_PROCESS_CONFIG")) is not None:
        paths["COVERAGE_PROCESS_CONFIG"] = coverage
    result = Repo(root, tmp_path, paths, tmp_path / "unused", "")
    result.run("git", "init", "-q")
    entrypoint = Path(sys.executable).with_name("agesecrets")
    assert entrypoint.is_file(), "Run uv sync to install agesecrets before testing."
    (directory / "agesecrets").symlink_to(entrypoint)
    result.key, result.public = result.generate("identity")
    return result


@pytest.fixture
def repo(tmp_path: Path) -> Repo:
    return _repo(tmp_path, with_nix=True)


@pytest.fixture
def nix_free_repo(tmp_path: Path) -> Repo:
    return _repo(tmp_path, with_nix=False)
