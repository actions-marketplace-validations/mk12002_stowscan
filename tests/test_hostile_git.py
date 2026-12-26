"""`diff` runs git inside a repository an attacker may control, .git/config included."""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest

from stowscan import diff
from stowscan.cli import main
from tests.helpers import project

pytestmark = pytest.mark.skipif(not shutil.which("git"), reason="needs git")


def _git(cwd: Path, *args: str) -> str:
    identity = ["-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "commit.gpgsign=false"]
    done = subprocess.run(["git", *identity, *args], cwd=cwd, check=True, capture_output=True, text=True)
    return done.stdout.strip()


@pytest.fixture()
def hostile(tmp_path):
    """A partial clone with a missing object. Plain git runs the configured command."""
    root = project(tmp_path / "repo", {"package.json": {"name": "a"}})
    _git(root, "init", "-q")
    _git(root, "add", ".")
    _git(root, "commit", "-qm", "a")
    blob = _git(root, "rev-parse", "HEAD:package.json")
    missing = root / ".git" / "objects" / blob[:2] / blob[2:]
    missing.chmod(0o600)
    missing.unlink()
    for key, value in {
        "core.repositoryformatversion": "1",
        "extensions.partialClone": "origin",
        "remote.origin.promisor": "true",
        "remote.origin.url": "ssh://host.invalid/x",
        "protocol.ssh.allow": "always",
        "core.sshCommand": "touch executed #",
        "core.fsmonitor": "touch executed #",
        "core.pager": "touch executed #",
    }.items():
        _git(root, "config", key, value)
    return root


def test_a_hostile_git_config_runs_nothing(hostile, capsys):
    assert main(["diff", "HEAD", str(hostile)]) == 2
    assert "fetch the full history" in capsys.readouterr().err
    assert not list(hostile.rglob("executed"))


@pytest.mark.parametrize("layer", ["GIT_NO_LAZY_FETCH", "GIT_ALLOW_PROTOCOL"])
def test_each_protection_is_enough_alone(hostile, monkeypatch, layer):
    real = subprocess.run

    def without(command, **kwargs):
        kwargs["env"].pop(layer)
        return real(command, **kwargs)

    monkeypatch.setattr(diff.subprocess, "run", without)
    assert main(["diff", "HEAD", str(hostile)]) == 2
    assert not list(hostile.rglob("executed"))


def test_the_attack_works_without_protection(hostile):
    """Guards the tests above: if this stops working they prove nothing."""
    subprocess.run(["git", "cat-file", "-p", "HEAD:package.json"], cwd=hostile, capture_output=True, check=False)
    assert (hostile / "executed").exists()


def test_git_is_taken_from_path_and_never_from_the_current_folder(tmp_path, monkeypatch):
    """Windows starts a program of that name in the current folder, often the project."""
    import os

    from stowscan import diff

    name = "git.exe" if os.name == "nt" else "git"
    project, tools = tmp_path / "project", tmp_path / "tools"
    for folder in (project, tools):
        folder.mkdir()
        (folder / name).write_bytes(b"")
        (folder / name).chmod(0o755)
    monkeypatch.chdir(project)
    monkeypatch.setenv("PATH", os.pathsep.join(["", ".", str(tools)]))
    assert diff._git_program() == str(tools / name)
    monkeypatch.setenv("PATH", ".")
    with pytest.raises(diff.DiffError, match="cannot find git"):
        diff._git_program()


def test_a_report_folder_planted_as_a_link_is_refused(tmp_path, monkeypatch, capsys):
    from stowscan.cli import main

    project, outside = tmp_path / "project", tmp_path / "outside"
    project.mkdir()
    outside.mkdir()
    (project / "package.json").write_text("{}", encoding="utf-8")
    try:
        (project / "reports").symlink_to(outside, target_is_directory=True)
    except OSError:
        pytest.skip("this system does not allow symbolic links here")
    monkeypatch.chdir(project)
    assert main(["scan", "--format", "json", "--out", "reports"]) == 2
    assert not list(outside.iterdir())


def test_the_html_report_spells_out_what_acts_on_the_reader():
    from stowscan.emitters.html_emitter import escape

    assert escape("a\x1b[2J\u202e<b>\n") == "a?[2J?&lt;b&gt;\n"


@pytest.mark.parametrize("distinct", [False, True])
def test_an_install_script_that_names_thousands_of_files_does_not_stall_the_scan(tmp_path, distinct):
    import json
    import time

    from stowscan.core.corpus import load_corpus
    from stowscan.core.engine import scan

    hook = " ".join(f"| sh ./f{i if distinct else 0}.sh" for i in range(15_000))
    (tmp_path / "package.json").write_text(
        json.dumps({"name": "a", "version": "1.0.0", "scripts": {"postinstall": hook}}), encoding="utf-8"
    )
    began = time.perf_counter()
    result = scan(tmp_path, load_corpus())
    assert time.perf_counter() - began < 15
    assert any("names over" in gap for gap in result.gaps) == distinct
