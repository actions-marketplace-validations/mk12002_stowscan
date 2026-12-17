"""Scanning a package file. The archive is hostile, so most tests attack it."""

from __future__ import annotations

import io
import json
import os
import tarfile
import zipfile
from pathlib import Path

import pytest

from stowscan import archive, mcp_server
from stowscan.cli import main
from stowscan.core.corpus import load_corpus

CORPUS = load_corpus()


def tgz(path: Path, files: dict[str, str], links: dict[str, str] | None = None) -> Path:
    with tarfile.open(path, "w:gz") as t:
        for name, text in files.items():
            info = tarfile.TarInfo(name)
            info.size = len(text.encode())
            t.addfile(info, io.BytesIO(text.encode()))
        for name, target in (links or {}).items():
            info = tarfile.TarInfo(name)
            info.type, info.linkname = tarfile.SYMTYPE, target
            t.addfile(info)
    return path


def wheel(path: Path, files: dict[str, str]) -> Path:
    with zipfile.ZipFile(path, "w") as z:
        for name, text in files.items():
            z.writestr(name, text)
    return path


def found(path: Path) -> dict[str, set[str]]:
    out: dict[str, set[str]] = {}
    for f in archive.scan_archive(path, CORPUS).findings:
        out.setdefault(f.rule_id, set()).add(f.package.name)
    return out


NPM = {"name": "@zz/tool", "version": "1.0.0", "scripts": {"postinstall": "node i.js"}}


def test_npm_package(tmp_path):
    files = {"package/package.json": json.dumps(NPM), "package/i.js": "fetch('https://a.oast.fun')"}
    result = found(tgz(tmp_path / "tool.tgz", files))
    assert result["R3-B9"] == {"@zz/tool"}


def test_the_name_itself_is_judged(tmp_path):
    files = {"package/package.json": json.dumps({"name": "expresz", "version": "1.0.0"})}
    assert found(tgz(tmp_path / "x.tgz", files)) == {"R1": {"expresz"}}


def test_sdist_wheel_and_crate(tmp_path):
    sdist = {
        "zz-1.0/PKG-INFO": "Name: reqeusts\nVersion: 1.0\n",
        "zz-1.0/setup.py": "x = 'a.oast.fun'\n",
    }
    result = found(tgz(tmp_path / "zz-1.0.tar.gz", sdist))
    assert "R3-B9" in result and "reqeusts" in result["R1"]
    built = {
        "zz-1.0.dist-info/METADATA": "Name: zz\nVersion: 1.0\n\nbody",
        "zz.pth": "import os; exec('1')\n",
    }
    assert "R3-B5" in found(wheel(tmp_path / "zz-1.0-py3-none-any.whl", built))
    crate = {
        "zz-1.0/Cargo.toml": '[package]\nname = "zz"\nversion = "1.0.0"\n',
        "zz-1.0/build.rs": '// \nlet a = "a.oast.fun";',
    }
    assert "R3-B9" in found(tgz(tmp_path / "zz-1.0.crate", crate))


@pytest.mark.parametrize(
    "decoy",
    [
        {"package/PKG-INFO": "Name: a\nVersion: 1\n"},
        {"package/setup.py": ""},
        {"package/zz-1.dist-info/METADATA": "Name: a\nVersion: 1\n"},
        {"zz-1.dist-info/METADATA": "Name: a\nVersion: 1\n"},
    ],
)
def test_a_decoy_does_not_hide_install_hooks(tmp_path, decoy):
    files = {
        "package/package.json": json.dumps(NPM),
        "package/i.js": "fetch('https://a.oast.fun')",
        **decoy,
    }
    assert "R3-B9" in found(tgz(tmp_path / "tool.tgz", files))


def test_nothing_is_written_outside(tmp_path):
    names = ("../up.txt", "/abs.txt", "a/../../up2.txt", "..\\win.txt", "C:/drive.txt", "ok/in.txt")
    target = tmp_path / "t" / "target"
    target.mkdir(parents=True)
    path = tgz(
        tmp_path / "x.tgz", dict.fromkeys(names, "x"), {"link": "/etc/passwd", "ok/l": "../../.."}
    )
    archive.unpack(path, target)
    written = {p.relative_to(tmp_path / "t").parts[0] for p in (tmp_path / "t").rglob("*")}
    assert written == {"target"}
    assert not any(p.is_symlink() for p in target.rglob("*"))
    assert (target / "ok" / "in.txt").is_file() and "C:" not in os.listdir(target)


def test_a_package_name_cannot_escape(tmp_path):
    for name in ("../../evil", "a/b/c", "..", "C:\\x", ""):
        manifest = {**NPM, "name": name}
        files = {
            "package/package.json": json.dumps(manifest),
            "package/i.js": "fetch('https://a.oast.fun')",
        }
        assert "R3-B9" in found(tgz(tmp_path / "x.tgz", files)), name


def test_bombs_are_refused(tmp_path, monkeypatch):
    monkeypatch.setattr(archive, "_MAX_TOTAL", 1000)
    for path in (
        tgz(tmp_path / "x.tgz", {"a": "x" * 2000}),
        wheel(tmp_path / "x.whl", {"a": "x" * 2000}),
    ):
        with pytest.raises(archive.ArchiveError, match="more than"):
            archive.unpack(path, tmp_path / "out")
    monkeypatch.setattr(archive, "_MAX_FILES", 3)
    with pytest.raises(archive.ArchiveError, match="more than"):
        archive.unpack(tgz(tmp_path / "y.tgz", {str(i): "" for i in range(5)}), tmp_path / "out")


def test_command_line(tmp_path, capsys):
    path = tgz(
        tmp_path / "x.tgz",
        {"package/package.json": json.dumps({"name": "expresz", "version": "1.0.0"})},
    )
    assert main([str(path), "--fail-on", "P1"]) == 1
    assert str(path) in capsys.readouterr().out
    (tmp_path / "broken.tgz").write_bytes(b"\x1f\x8bnope")
    assert main(["scan", str(tmp_path / "broken.tgz")]) == 2
    assert "cannot read the archive" in capsys.readouterr().err
    (tmp_path / "notes.txt").write_text("x")
    assert main(["scan", str(tmp_path / "notes.txt")]) == 2


def test_other_content_and_mcp(tmp_path):
    path = tgz(tmp_path / "x.tgz", {"readme": "hello"})
    assert archive.scan_archive(path, CORPUS).coverage == "none"
    bad = tmp_path / "bad.tgz"
    bad.write_bytes(b"x")
    request = {"jsonrpc": "2.0", "id": 1, "method": "tools/call"}

    def call(target: Path):
        params = {"name": "scan_project", "arguments": {"path": str(target)}}
        return mcp_server.handle({**request, "params": params})["result"]

    assert not call(path)["isError"] and call(bad)["isError"]


def test_a_file_that_cannot_be_unpacked_is_listed(tmp_path):
    files = {"package/package.json": '{"name":"a","version":"1.0.0"}', "package/" + "x" * 250: "a"}
    report = archive.scan_archive(tgz(tmp_path / "a.tgz", files), load_corpus())
    assert any("could not be unpacked" in gap for gap in report.gaps)
