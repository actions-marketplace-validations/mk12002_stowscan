"""The GitHub Action script, run as GitHub runs it but with a stand-in `gh`."""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from tests.helpers import project

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "action" / "run.sh"
pytestmark = pytest.mark.skipif(
    sys.platform == "win32" or not SCRIPT.is_file() or not shutil.which("bash") or not shutil.which("git"),
    reason="runs on Linux and macOS, where the action runs",
)


@pytest.fixture()
def run(tmp_path):
    tools = tmp_path / "bin"
    tools.mkdir()
    (tools / "python3").symlink_to(sys.executable)
    gh = tools / "gh"
    gh.write_text('#!/bin/sh\necho "$@" >> "$GH_LOG"\ncase "$*" in *--paginate*) echo "$GH_PREVIOUS";; esac\n')
    gh.chmod(0o755)

    def call(cwd: Path, **inputs: str):
        env = {
            **os.environ,
            "PATH": f"{tools}{os.pathsep}{os.environ['PATH']}",
            "GITHUB_ACTION_PATH": str(ROOT),
            "RUNNER_TEMP": str(tmp_path / "rt"),
            "GITHUB_OUTPUT": str(tmp_path / "output"),
            "GITHUB_STEP_SUMMARY": str(tmp_path / "summary"),
            "GITHUB_REPOSITORY": "o/r",
            "GH_LOG": str(tmp_path / "gh.log"),
            "GH_PREVIOUS": "",
            **inputs,
        }
        return subprocess.run(["bash", str(SCRIPT)], cwd=cwd, env=env, capture_output=True, text=True, check=False)

    return call


def test_scan_fails_the_job_and_writes_outputs(run, tmp_path):
    app = project(tmp_path / "app", {"package.json": {"dependencies": {"expresz": "1"}}})
    assert run(app, INPUT_FAIL_ON="P1").returncode == 1
    output = (tmp_path / "output").read_text()
    assert "exit-code=1" in output and "sarif-file=" in output
    assert "expresz" in (tmp_path / "summary").read_text()
    assert run(app, INPUT_FAIL_ON="").returncode == 0
    assert run(app, INPUT_FAIL_ON="P1", INPUT_ARGS="--ignore-rule=R1\n\n--internal-prefix=a b").returncode == 0


def test_comment_is_created_then_updated(run, tmp_path):
    app = project(tmp_path / "app", {"package.json": "{}"})
    log = tmp_path / "gh.log"
    run(app, INPUT_COMMENT="true", PR_NUMBER="7")
    assert "issues/7/comments -F" in log.read_text()
    run(app, INPUT_COMMENT="true", PR_NUMBER="7", GH_PREVIOUS="42")
    assert "PATCH repos/o/r/issues/comments/42" in log.read_text()


def test_base_is_fetched_into_a_shallow_checkout(run, tmp_path):
    def git(*args: str, cwd: Path) -> str:
        identity = ["-c", "user.name=t", "-c", "user.email=t@example.invalid"]
        return subprocess.run(
            ["git", *identity, *args], cwd=cwd, check=True, capture_output=True, text=True
        ).stdout.strip()

    origin = project(tmp_path / "origin", {"package.json": {"dependencies": {"expresz": "1"}}})
    git("init", "-q", "-b", "main", cwd=origin)
    git("add", ".", cwd=origin)
    git("commit", "-qm", "a", cwd=origin)
    base = git("rev-parse", "HEAD", cwd=origin)
    project(origin, {"package.json": {"dependencies": {"expresz": "1", "lodahs": "1"}}})
    git("commit", "-qam", "b", cwd=origin)
    git("clone", "-q", "--depth", "1", origin.as_uri(), str(tmp_path / "clone"), cwd=tmp_path)
    done = run(tmp_path / "clone", INPUT_BASE=base, INPUT_FAIL_ON="P1")
    assert done.returncode == 1, done.stderr
    assert "lodahs" in done.stdout and "expresz" not in done.stdout
