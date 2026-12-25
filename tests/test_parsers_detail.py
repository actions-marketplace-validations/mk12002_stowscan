"""Every dependency form the parsers claim to understand."""

from __future__ import annotations

import subprocess
import sys

import pytest

from stowscan.core.engine import collect, discover
from stowscan.core.models import PackageRef
from stowscan.ecosystems.npm_eco import classify_spec
from tests.helpers import project, rules, scan_files


def _context(root, ecosystem, files):
    root = project(root, files)
    found = discover(root)
    (ctx,) = collect(root, found, [ecosystem])
    return ctx


def _declared(ctx) -> dict[str, PackageRef]:
    return {d.name: d for d in ctx.declared}


# -- PyPI --------------------------------------------------------------------

REQUIREMENTS = """\
# a comment
requests==2.32.0  # trailing comment
flask[async]>=3.0 ; python_version > "3.8"
urllib3==2.0 \\
    --hash=sha256:aaaa \\
    --hash=sha256:bbbb
direct @ https://example.invalid/direct-1.0.tar.gz
-e git+https://example.invalid/team/edit.git@main#egg=edited
git+https://example.invalid/team/bare.git
-e .
./local.whl
--index-url https://index.example.invalid/simple
-f https://links.example.invalid/
--trusted-host index.example.invalid
-r more/extra.txt
-c missing.txt
-r https://example.invalid/r.txt
--no-binary :all:
"""


def test_requirements_syntax(tmp_path):
    ctx = _context(
        tmp_path,
        "pypi",
        {
            "requirements.txt": REQUIREMENTS,
            # It includes its parent: a loop must end.
            "more/extra.txt": "-r ../requirements.txt\nrich\n",
        },
    )
    declared = _declared(ctx)
    assert set(declared) == {"requests", "flask", "urllib3", "direct", "edited", "bare", "rich"}
    assert declared["requests"].version == "==2.32.0"
    assert declared["flask"].version == ">=3.0"
    assert declared["direct"].source == "url"
    assert declared["edited"].source == "git"
    assert declared["rich"].declared_in == "more/extra.txt"
    assert [i.kind for i in ctx.indexes] == ["index", "find-links", "trusted-host"]
    assert len(ctx.gaps) == 2  # the missing file and the remote one


PYPROJECT = """\
[build-system]
requires = ["hatchling"]

[project]
dependencies = ["requests>=2"]
[project.optional-dependencies]
cli = ["rich"]

[dependency-groups]
test = ["pytest", {include-group = "x"}]

[tool.uv]
dev-dependencies = ["ruff"]
index-strategy = "unsafe-best-match"
[tool.uv.sources]
forked = { git = "https://example.invalid/forked", rev = "main" }
archive = { url = "https://example.invalid/a.tar.gz" }
[[tool.uv.index]]
url = "https://first.example.invalid/simple"
[[tool.uv.index]]
url = "https://second.example.invalid/simple"
[[tool.uv.index]]
url = "https://pinned.example.invalid/simple"
explicit = true

[tool.pdm.dev-dependencies]
lint = ["mypy"]

[tool.poetry.dependencies]
python = "^3.11"
flask = "^3.0"
gitdep = { git = "https://example.invalid/g.git", rev = "abc" }
localdep = { path = "../x" }
many = [{ version = "1" }, { version = "2" }]
[tool.poetry.group.dev.dependencies]
black = { version = "^24" }
"""


def test_pyproject_tables(tmp_path):
    ctx = _context(tmp_path, "pypi", {"pyproject.toml": PYPROJECT})
    declared = _declared(ctx)
    assert set(declared) == {
        "hatchling", "requests", "rich", "pytest", "ruff", "forked", "archive",
        "mypy", "flask", "gitdep", "many", "black",
    }  # fmt: skip
    assert declared["forked"].resolved_from == "git+https://example.invalid/forked@main"
    assert declared["black"].version == "^24"
    assert [i.kind for i in ctx.indexes] == ["index", "extra-index", "index", "unsafe-strategy"]


def test_index_rules(tmp_path):
    r = scan_files(
        tmp_path,
        {
            "pyproject.toml": PYPROJECT,
            "requirements.txt": "--index-url http://plain.example.invalid/simple\n--trusted-host h.example\nrich\n",
        },
    )
    messages = " ".join(f.message for f in r.findings if f.rule_id == "R2-INDEX")
    for part in ("second.example.invalid", "unsafe-best-match", "plain.example.invalid", "h.example"):
        assert part in messages
    assert "pinned.example.invalid" not in messages


def test_pipfile_and_its_lock(tmp_path):
    ctx = _context(
        tmp_path,
        "pypi",
        {
            "Pipfile": '[[source]]\nurl = "https://pypi.org/simple"\nname = "pypi"\n\n'
            '[packages]\nrequests = "*"\nforked = {git = "https://example.invalid/f.git"}\n\n[dev-packages]\npytest = "*"\n',
            "Pipfile.lock": {
                "_meta": {"sources": [{"name": "pypi", "url": "https://pypi.org/simple"}]},
                "default": {
                    "requests": {"version": "==2.32.0", "index": "pypi", "hashes": ["sha256:aa"]},
                    "forked": {"git": "https://example.invalid/f.git", "ref": "abc"},
                    "mine": {"path": "."},
                },
                "develop": {"pytest": {"version": "==8.0"}},
            },
        },
    )
    assert set(_declared(ctx)) == {"requests", "forked", "pytest"}
    locked = {lp.ref.name: lp for lp in ctx.locked}
    assert set(locked) == {"requests", "forked", "pytest"}
    assert locked["requests"].integrity == "sha256:aa"
    assert locked["requests"].registry_url == "https://pypi.org/simple"
    assert locked["forked"].ref.source == "git"


def test_setup_cfg(tmp_path):
    text = (
        "[options]\ninstall_requires =\n    requests>=2\n    flask\nsetup_requires = wheel\n"
        "[options.extras_require]\ndev = pytest\n"
    )
    assert set(_declared(_context(tmp_path, "pypi", {"setup.cfg": text}))) == {
        "requests", "flask", "wheel", "pytest",
    }  # fmt: skip
    assert "R0" in rules(scan_files(tmp_path / "bad", {"setup.cfg": "no section\n"}))


def test_toml_lock_sources(tmp_path):
    uv = """
[[package]]
name = "app"
version = "0"
source = { editable = "." }
[[package]]
name = "requests"
version = "2.32.0"
source = { registry = "https://pypi.org/simple" }
sdist = { url = "https://files.pythonhosted.org/r.tar.gz", hash = "sha256:aa" }
[[package]]
name = "forked"
version = "1"
source = { git = "https://example.invalid/f?rev=x#abc" }
[[package]]
name = "archive"
version = "1"
source = { url = "https://example.invalid/a.tar.gz" }
"""
    poetry = """
[[package]]
name = "flask"
version = "3.0"
files = [{file = "flask.whl", hash = "sha256:bb"}]
[[package]]
name = "local"
version = "1"
[package.source]
type = "directory"
url = "../local"
[[package]]
name = "fromgit"
version = "1"
[package.source]
type = "git"
url = "https://example.invalid/g.git"
"""
    pylock = """
lock-version = "1.0"
[[packages]]
name = "rich"
version = "13"
wheels = [{ url = "https://example.invalid/r.whl", hashes = { sha256 = "cc" } }]
[[packages]]
name = "viavcs"
[packages.vcs]
type = "git"
url = "https://example.invalid/v.git"
"""
    ctx = _context(tmp_path, "pypi", {"uv.lock": uv, "poetry.lock": poetry, "pylock.toml": pylock})
    locked = {lp.ref.name: (lp.ref.source, lp.integrity) for lp in ctx.locked}
    assert locked == {
        "requests": ("", "sha256:aa"),
        "forked": ("git", ""),
        "archive": ("url", ""),
        "flask": ("", "sha256:bb"),
        "fromgit": ("git", ""),
        "rich": ("", "sha256:cc"),
        "viavcs": ("git", ""),
    }


def test_installed_python_environment(tmp_path):
    site = ".venv/lib/python3.12/site-packages"
    ctx = _context(
        tmp_path,
        "pypi",
        {
            f"{site}/requests-2.32.0.dist-info/METADATA": "x",
            f"{site}/requests/__init__.py": "VERSION = 1\n",
            f"{site}/sitecustomize.py": "x = 1\n",
            f"{site}/empty.pth": "",
        },
    )
    assert [(p.name, p.version) for p in ctx.installed] == [("requests", "2.32.0")]
    assert {(s.trigger, s.package.name) for s in ctx.install_scripts} == {
        ("import", "requests"),
        ("startup", "sitecustomize.py"),
    }


# -- npm ---------------------------------------------------------------------


@pytest.mark.parametrize(
    ("spec", "kind"),
    [
        ("^1.0.0", ""),
        ("latest", ""),
        ("npm:other@1", "alias"),
        ("file:../x", "local"),
        ("workspace:*", "local"),
        ("catalog:", "local"),
        ("git+ssh://git@example.invalid/a/b.git", "git"),
        ("https://example.invalid/a/b.git#main", "git"),
        ("https://example.invalid/a.tgz", "url"),
        ("someone/thing", "git"),
        ("github:someone/thing#v1", "git"),
    ],
)
def test_npm_specs(spec, kind):
    assert classify_spec(spec) == kind


def test_npm_alias_hiding_another_package(tmp_path):
    files = {"package.json": {"dependencies": {"lodash": "npm:zz-not-lodash@1.0.0"}}}
    r = scan_files(tmp_path, files)
    assert "R1-ALIAS" in rules(r)
    assert "zz-not-lodash" in {f.package.name for f in r.findings}


def test_npm_odd_manifests(tmp_path):
    for i, text in enumerate(["[]", '{"dependencies": []}', '{"scripts": {"install": 3}}', "{}", "nope"]):
        scan_files(tmp_path / str(i), {"package.json": text})
    r = scan_files(tmp_path / "gyp", {"package.json": {"name": "a"}, "binding.gyp": "{'x': '<!(curl http://x)'}"})
    assert "R3-B1" in rules(r)


def test_installed_npm_layouts(tmp_path):
    pnpm = "node_modules/.pnpm/deep@1.0.0/node_modules/deep"
    ctx = _context(
        tmp_path,
        "npm",
        {
            "package.json": {"name": "app"},
            "node_modules/a/package.json": {"name": "a", "version": "1"},
            "node_modules/a/node_modules/b/package.json": {"name": "b", "version": "2"},
            "node_modules/@s/c/package.json": {"name": "@s/c", "version": "3"},
            f"{pnpm}/package.json": {"name": "deep", "version": "1.0.0"},
            "node_modules/broken/package.json": "{",
            "node_modules/.bin/tool": "x",
        },
    )
    assert {p.name for p in ctx.installed} == {"a", "b", "@s/c", "deep"}
    assert any("broken" in g for g in ctx.gaps)


def test_package_lock_v1_nesting_and_sources(tmp_path):
    lock = {
        "lockfileVersion": 1,
        "dependencies": {
            "a": {"version": "1.0.0", "dependencies": {"b": {"version": "2.0.0"}}},
            "al": {"version": "npm:real@3.0.0"},
            "g": {"version": "git+ssh://git@example.invalid/g.git#abc"},
            "odd": 3,
        },
    }
    ctx = _context(tmp_path, "npm", {"package-lock.json": lock})
    found = {lp.ref.name: (lp.ref.version, lp.depth, lp.ref.source) for lp in ctx.locked}
    assert found["b"] == ("2.0.0", 2, "")
    assert found["real"][0] == "3.0.0"
    assert found["g"][2] == "git"


def test_pnpm_and_bun_git_packages(tmp_path):
    pnpm = (
        "lockfileVersion: '9.0'\npackages:\n\n"
        "  g@https://codeload.github.com/x/g/tar.gz/abc:\n    resolution: {tarball: https://codeload.github.com/x/g/tar.gz/abc}\n\n"
        "  native@1.0.0:\n    resolution: {integrity: sha512-a}\n    requiresBuild: true\n"
    )
    ctx = _context(tmp_path / "p", "npm", {"pnpm-lock.yaml": pnpm})
    locked = {lp.ref.name: lp for lp in ctx.locked}
    assert locked["native"].has_install_script
    assert locked["g"].ref.source
    bun = '{"packages": {"g": ["g@github:x/g#abc", {}, "x-g-abc"], "w": ["w@workspace:pkgs/w"], "odd": 3}}'
    ctx = _context(tmp_path / "b", "npm", {"bun.lock": bun})
    assert [(lp.ref.name, lp.ref.source) for lp in ctx.locked] == [("g", "git")]


# -- Cargo and Go ------------------------------------------------------------


def test_cargo_tables(tmp_path):
    manifest = """
[package]
name = "app"
[dependencies]
serde = "1"
log = { package = "zz-other-log", version = "0.4" }
forked = { git = "https://example.invalid/f", rev = "abc" }
local = { path = "../x" }
shared = { workspace = true }
[target.'cfg(unix)'.dependencies]
libc = "0.2"
[workspace.dependencies]
shared = "2"
[patch.crates-io]
serde = { git = "https://example.invalid/serde" }
"""
    lock = """
[[package]]
name = "app"
version = "0.1.0"
[[package]]
name = "serde"
version = "1.0.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
[[package]]
name = "forked"
version = "1.0.0"
source = "git+https://example.invalid/f#abc"
"""
    ctx = _context(tmp_path, "cargo", {"Cargo.toml": manifest, "Cargo.lock": lock, "build.rs": "fn main() {}"})
    declared = {(d.name, d.source) for d in ctx.declared}
    assert declared == {
        ("serde", ""), ("serde", "git"), ("zz-other-log", ""), ("forked", "git"), ("libc", ""), ("shared", ""),
    }  # fmt: skip
    assert [(lp.ref.name, lp.ref.source) for lp in ctx.locked] == [("serde", ""), ("forked", "git")]
    assert [s.origin for s in ctx.install_scripts] == ["build.rs"]
    assert {"R1-ALIAS", "R4-HASH", "R4-SOURCE"} <= rules(scan_files(tmp_path, {}))


def test_go_directives(tmp_path):
    gomod = """
module example.invalid/app
go 1.22
require github.com/spf13/cobra v1.8.0
require (
    github.com/stretchr/testify v1.9.0 // indirect
    example.invalid/lib v1.0.0
)
replace github.com/spf13/cobra => github.com/zz-someone/cobra v1.8.1
replace (
    example.invalid/lib => ../lib
)
"""
    gosum = "github.com/stretchr/testify v1.9.0 h1:aaaa=\ngithub.com/stretchr/testify v1.9.0/go.mod h1:bbbb=\n\n"
    ctx = _context(tmp_path, "go", {"go.mod": gomod, "go.sum": gosum})
    declared = _declared(ctx)
    assert set(declared) == {"github.com/stretchr/testify", "github.com/zz-someone/cobra"}
    assert declared["github.com/zz-someone/cobra"].alias == "github.com/spf13/cobra"
    assert "github.com/stretchr/testify" in {lp.ref.name for lp in ctx.locked}
    assert "R1-ALIAS" in rules(scan_files(tmp_path, {}))
    bad = scan_files(tmp_path / "bad", {"go.mod": "hello\n", "go.sum": "only-one-field\n"})
    assert rules(bad) == {"R0"} and bad.coverage == "partial"


# -- following scripts -------------------------------------------------------

JS = "const https = require('https');\nconst all = JSON.stringify(process.env);\n"
PY = "import urllib.request, os\nurllib.request.Request\nsnapshot = dict(os.environ)\n"


@pytest.mark.parametrize(
    "files",
    [
        {"i.sh": "#!/bin/sh\n# comment\nnode lib/p.js\n", "lib/p.js": JS, "run": "sh i.sh"},
        {"i.js": "require('child_process').spawn('node', ['p.js'])", "p.js": JS, "run": "node i.js"},
        {"i.js": "const {fork} = x; fork('./p.js')", "p.js": JS, "run": "node i.js"},
        {"i.js": "1", "p.js": JS, "run": "node -r ./p.js i.js"},
        {"i.py": "from helper import go\n", "helper.py": PY, "run": "python i.py"},
        {"i.py": "import subprocess\nsubprocess.run(['python', 'p.py'])\n", "p.py": PY, "run": "python i.py"},
    ],
)
def test_scripts_started_by_scripts(tmp_path, files):
    files = dict(files)
    files["package.json"] = {"name": "a", "scripts": {"install": files.pop("run")}}
    assert {"R3-B1", "R3-B2"} <= rules(scan_files(tmp_path, files))


def test_setup_py_helper_module(tmp_path):
    setup = "import helper\nimport mypkg\nfrom setuptools import setup\nsetup(name='x')\n"
    r = scan_files(tmp_path, {"setup.py": setup, "helper.py": PY, "mypkg/__init__.py": PY})
    assert {f.evidence.file_path for f in r.findings} == {"helper.py"}


def test_scripts_that_call_each_other_end(tmp_path):
    files = {"a.sh": "sh b.sh\n", "b.sh": "sh a.sh\n"}
    r = scan_files(tmp_path, {**files, "package.json": {"name": "a", "scripts": {"install": "sh a.sh"}}})
    assert r.stats["scripts"] == 3


def test_too_many_scripts_is_a_gap(tmp_path):
    files: dict[str, object] = {f"m{i}.js": "1" for i in range(70)}
    files["i.js"] = "\n".join(f"require('./m{i}')" for i in range(70))
    files["package.json"] = {"name": "a", "scripts": {"install": "node i.js"}}
    assert any("over 60 files" in g for g in scan_files(tmp_path, files).gaps)


# -- robustness --------------------------------------------------------------


def test_wrong_types_cost_one_file_not_the_scan(tmp_path):
    r = scan_files(
        tmp_path,
        {
            "a/poetry.lock": '[[package]]\nname = "requests"\nversion = "1"\nfiles = 3\n',
            "b/package.json": {"name": "b", "dependencies": {"expresz": "1"}},
        },
    )
    assert "R1" in rules(r)


def test_unexpected_parser_error_becomes_a_finding(tmp_path, monkeypatch):
    from stowscan.ecosystems.go_eco import GoEcosystem

    def broken(self, path, ctx):
        raise KeyError("surprise")

    monkeypatch.setattr(GoEcosystem, "parse_manifest", broken)
    r = scan_files(tmp_path, {"go.mod": "module x\n"})
    assert rules(r) == {"R0"} and r.coverage == "none"  # the only file gave nothing


def test_oversized_file_is_a_gap(tmp_path, monkeypatch):
    from stowscan.ecosystems import base

    monkeypatch.setattr(base, "MAX_FILE_BYTES", 10)
    assert any("too large" in g for g in scan_files(tmp_path, {"package.json": {"name": "abc"}}).gaps)


def test_file_limit_is_a_gap(tmp_path, monkeypatch):
    from stowscan.core import engine

    monkeypatch.setattr(engine, "MAX_FILES_WALKED", 2)
    r = scan_files(tmp_path, {"a": "", "b": "", "c": "", "package.json": "{}"})
    assert any("stopped after" in g for g in r.gaps)


def test_unsupported_ecosystems_are_listed(tmp_path):
    r = scan_files(tmp_path, {"Gemfile.lock": "x", "pom.xml": "x"})
    assert len(r.gaps) == 2 and r.coverage != "complete"


def test_runs_as_a_module_and_never_imports_from_the_project(tmp_path):
    project(tmp_path, {"json.py": "raise SystemExit('hijacked')", "package.json": "{}"})
    import os
    from pathlib import Path

    import stowscan

    env = {**os.environ, "PYTHONPATH": str(Path(stowscan.__file__).parents[1]), "PYTHONSAFEPATH": "1"}
    done = subprocess.run(
        [sys.executable, "-m", "stowscan", "scan"], cwd=tmp_path, env=env, capture_output=True, text=True, check=False
    )
    assert done.returncode == 0 and "hijacked" not in done.stdout + done.stderr
