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
