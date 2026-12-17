"""Security hardening regression tests.

Stowscan parses untrusted input (manifests, lockfiles, install scripts). These
tests assert the parser-hardening guarantees in THREAT_MODEL.md hold: no
arbitrary file reads outside the scan root, no crash on adversarial input, and
no catastrophic-backtracking / decode-amplification DoS.
"""

from __future__ import annotations

import json
import os
import time
from pathlib import Path

import pytest

from stowscan.core.corpus import load_corpus
from stowscan.core.engine import scan
from stowscan.core.models import InstallScript, PackageRef
from stowscan.ecosystems.base import resolve_within_root
from stowscan.ecosystems.npm_eco import NpmEcosystem
from stowscan.rules.behavior import _scan_script


def _scan(path):
    return scan(path, load_corpus(), generated_at="FIXED")


# --- Path traversal / arbitrary file read -----------------------------------


def test_install_hook_cannot_read_outside_root(tmp_path):
    """A malicious package.json whose postinstall runs `node ../secret.js`
    must NOT cause Stowscan to read a file outside the scanned tree."""
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "secret.js").write_text("const STOLEN='exfiltrated-content';\n")
    proj = tmp_path / "proj"
    proj.mkdir()
    rel = os.path.relpath(outside / "secret.js", proj).replace("\\", "/")
    (proj / "package.json").write_text(
        json.dumps(
            {
                "name": "evil",
                "version": "1.0.0",
                "scripts": {"postinstall": f"node {rel}"},
                "dependencies": {},
            }
        )
    )
    files = [p for p in proj.rglob("*") if p.is_file()]
    ctx = NpmEcosystem().scan(proj, files)
    # The out-of-root file must never be loaded into an install script.
    assert not any("STOLEN" in s.source for s in ctx.install_scripts)
    # And the refusal must be recorded, not silent.
    assert any("outside the project" in w for w in ctx.warnings)


def test_in_tree_node_invoke_is_still_followed(tmp_path):
    """The confinement must not break the legitimate case: a hook that runs a
    script *inside* the project is still analyzed."""
    proj = tmp_path / "proj"
    (proj / "scripts").mkdir(parents=True)
    (proj / "scripts" / "hook.js").write_text(
        "const https = require('https'); // network at install\n"
    )
    (proj / "package.json").write_text(
        json.dumps(
            {
                "name": "app",
                "version": "1.0.0",
                "scripts": {"postinstall": "node scripts/hook.js"},
            }
        )
    )
    files = [p for p in proj.rglob("*") if p.is_file()]
    ctx = NpmEcosystem().scan(proj, files)
    assert any(s.file_path.endswith("hook.js") for s in ctx.install_scripts)


@pytest.mark.skipif(not hasattr(os, "symlink"), reason="no symlink support")
def test_symlinked_manifest_escaping_root_is_refused(tmp_path):
    """A manifest that is a symlink to a file outside the scan root must not be
    read (symlink-escape variant of path traversal)."""
    proj = tmp_path / "proj"
    proj.mkdir()
    outside = tmp_path / "outside.json"
    outside.write_text('{"name":"x","dependencies":{"SECRET_LEAK":"1.0.0"}}')
    try:
        os.symlink(outside, proj / "package.json")
    except OSError:
        pytest.skip("symlink creation not permitted in this environment")
    r = _scan(proj)
    assert not any("SECRET_LEAK" in f.package.name for f in r.findings)
    assert any("outside the scan root" in w for w in r.warnings)


def test_resolve_within_root_helper(tmp_path):
    from stowscan.core.models import ScanContext

    ctx = ScanContext(ecosystem="npm", root=str(tmp_path))
    (tmp_path / "inside.txt").write_text("x")
    assert resolve_within_root(tmp_path / "inside.txt", ctx) is not None
    assert resolve_within_root(tmp_path / ".." / "escape.txt", ctx) is None
    assert resolve_within_root(Path("/etc/passwd"), ctx) is None


# --- Crash resistance (DoS) --------------------------------------------------


def test_deeply_nested_json_does_not_crash(tmp_path):
    """A deeply-nested lockfile must not raise RecursionError — it must become a
    graceful LOW finding."""
    (tmp_path / "package.json").write_text('{"name":"x"}')
    (tmp_path / "package-lock.json").write_text("[" * 50000 + "]" * 50000)
    r = _scan(tmp_path)  # must not raise
    assert isinstance(r.findings, list)


def test_deeply_nested_toml_does_not_crash(tmp_path):
    (tmp_path / "Cargo.toml").write_text(
        '[package]\nname="x"\nversion="0.1.0"\n'
        + "".join(f"[a{'.a'*i}]\n" for i in range(2000))
    )
    r = _scan(tmp_path)  # must not raise
    assert isinstance(r.findings, list)


def test_malformed_baseline_never_raises(tmp_path):
    from stowscan.core.baseline import load_baseline

    bad = tmp_path / "b.json"
    bad.write_text("[" * 50000 + "]" * 50000)
    assert load_baseline(bad).fingerprints == set()  # fail open, no crash


# --- ReDoS / decode-amplification -------------------------------------------


def _script(src: str) -> InstallScript:
    return InstallScript(
        ecosystem="npm",
        package=PackageRef("p", "p", "npm"),
        file_path="x.js",
        source=src,
        language="js",
        origin="postinstall",
    )


def test_behavior_scan_bounded_on_pathological_input():
    """A large, pathological install script (giant literals, long char-code
    runs) must scan in linear time — no catastrophic regex backtracking."""
    src = (
        'const a = "' + "A" * 400_000 + '";\n'
        "String.fromCharCode(" + "1" * 200_000 + "\n"
        'const c = "' + "0123456789abcdef" * 20_000 + '";\n'
    )
    start = time.perf_counter()
    _scan_script(_script(src))
    elapsed = time.perf_counter() - start
    assert elapsed < 3.0, f"scan took {elapsed:.1f}s — possible ReDoS"


def test_magic_byte_decode_is_bounded():
    """A huge base64 literal must not be fully decoded — only the header prefix
    is needed, so a 1 MB blob costs the same as a tiny one."""
    import base64

    # One continuous ~1 MB base64 literal whose decoded bytes start with the
    # ELF magic (inert payload — all zeros after the header).
    huge = base64.b64encode(b"\x7fELF" + b"\x00" * 750_000).decode()
    start = time.perf_counter()
    findings = _scan_script(_script(f'const p = "{huge}";'))
    elapsed = time.perf_counter() - start
    # It still detects the ELF header from the prefix...
    assert any(f.rule_id == "R3-B5" and "ELF" in f.message for f in findings)
    # ...without spending time decoding the whole megabyte.
    assert elapsed < 1.0, f"decode took {elapsed:.1f}s — not prefix-bounded"


# -- the folder being scanned attacks the scanner ----------------------------


def _link(link, target):
    try:
        link.symlink_to(target)
    except OSError:
        pytest.skip("symbolic links are not allowed here")


def test_a_planted_link_cannot_redirect_reports(tmp_path, monkeypatch, capsys):
    from stowscan.cli import main

    mine = tmp_path / "bashrc"
    mine.write_text("precious", encoding="utf-8")
    project = tmp_path / "project"
    (project / "stowscan-report").mkdir(parents=True)
    _link(project / "stowscan-report" / "stowscan-report.md", mine)
    _link(project / "baseline.json", mine)
    monkeypatch.chdir(project)
    assert main(["scan", "--format", "markdown"]) == 0
    assert main(["scan", "--write-baseline", "baseline.json"]) == 0
    assert mine.read_text(encoding="utf-8") == "precious"
    assert "Stowscan" in (project / "stowscan-report" / "stowscan-report.md").read_text(encoding="utf-8")


def test_a_linked_default_report_folder_is_refused(tmp_path, monkeypatch, capsys):
    from stowscan.cli import main

    (tmp_path / "elsewhere").mkdir()
    (tmp_path / "project").mkdir()
    _link(tmp_path / "project" / "stowscan-report", tmp_path / "elsewhere")
    monkeypatch.chdir(tmp_path / "project")
    assert main(["scan", "--format", "json"]) == 2
    assert not list((tmp_path / "elsewhere").iterdir())


def test_modules_in_the_scanned_folder_are_not_imported(tmp_path):
    import subprocess
    import sys

    for name in ("json", "tomllib", "argparse", "tempfile"):
        (tmp_path / f"{name}.py").write_text("open('executed', 'w')", encoding="utf-8")
    done = subprocess.run(
        [sys.executable, "-m", "stowscan", "."], cwd=tmp_path, capture_output=True, text=True, check=False
    )
    assert done.returncode == 0, done.stderr
    assert not (tmp_path / "executed").exists()


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="needs named pipes")
@pytest.mark.parametrize("name", ["package.json", ".npmrc", ".gitignore", "requirements.txt"])
def test_a_named_pipe_does_not_hang_the_scan(tmp_path, name):
    import subprocess
    import sys

    os.mkfifo(tmp_path / name)
    command = [sys.executable, "-m", "stowscan", "scan", str(tmp_path), "--respect-gitignore"]
    assert subprocess.run(command, capture_output=True, timeout=30, check=False).returncode == 0


def test_markdown_code_cannot_be_broken_out_of():
    from stowscan.emitters.markdown_emitter import _code

    for value in ("a\\|<img src=x>", "`<img src=x>`", "a|b"):
        shown = _code(value)
        assert shown.startswith("<code>") and shown.endswith("</code>")
        assert not set("`|\\<>") & set(shown[6:-7])


def test_html_report_forbids_everything_active(tmp_path):
    from stowscan.emitters import html_emitter

    text = html_emitter.emit(scan(tmp_path, load_corpus()))
    assert "default-src 'none'" in text and "<script" not in text
