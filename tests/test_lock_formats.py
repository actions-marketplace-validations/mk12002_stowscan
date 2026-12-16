"""Every supported lockfile format yields the right package names."""

from __future__ import annotations

import pytest

from stowaway.core.engine import collect, discover
from tests.helpers import project

H = "sha512-AAAA"

NPM_LOCKS = {
    "yarn classic": (
        "yarn.lock",
        '"@babel/core@^7.0.0", "@babel/core@^7.1.0":\n  version "7.1.0"\n'
        '  resolved "https://registry.yarnpkg.com/@babel/core/-/core-7.1.0.tgz#abc"\n'
        f"  integrity {H}\n\nlodash@^4.0.0:\n  version \"4.0.0\"\n"
        '  resolved "https://registry.yarnpkg.com/lodash/-/lodash-4.0.0.tgz"\n'
        f"  integrity {H}\n",
    ),
    "yarn berry": (
        "yarn.lock",
        "__metadata:\n  version: 8\n\n"
        '"@babel/core@npm:^7.0.0":\n  version: 7.1.0\n  resolution: "@babel/core@npm:7.1.0"\n'
        "  checksum: 10/abcdef\n  languageName: node\n  linkType: hard\n\n"
        '"lodash@npm:^4.0.0":\n  version: 4.0.0\n  resolution: "lodash@npm:4.0.0"\n'
        "  checksum: 10/abcdef\n  languageName: node\n  linkType: hard\n\n"
        '"app@workspace:.":\n  version: 0.0.0-use.local\n  resolution: "app@workspace:."\n'
        "  languageName: unknown\n  linkType: soft\n",
    ),
    "pnpm 5": (
        "pnpm-lock.yaml",
        "lockfileVersion: 5.4\npackages:\n\n"
        f"  /@babel/core/7.1.0:\n    resolution: {{integrity: {H}}}\n    dev: true\n\n"
        f"  /lodash/4.0.0:\n    resolution: {{integrity: {H}}}\n",
    ),
    "pnpm 6": (
        "pnpm-lock.yaml",
        "lockfileVersion: '6.0'\npackages:\n\n"
        f"  /@babel/core@7.1.0(supports-color@8.0.0):\n    resolution: {{integrity: {H}}}\n\n"
        f"  /lodash@4.0.0:\n    resolution: {{integrity: {H}}}\n",
    ),
    "pnpm 9": (
        "pnpm-lock.yaml",
        "lockfileVersion: '9.0'\npackages:\n\n"
        f"  '@babel/core@7.1.0':\n    resolution: {{integrity: {H}}}\n\n"
        f"  lodash@4.0.0:\n    resolution: {{integrity: {H}}}\n\nsnapshots:\n\n"
        "  '@babel/core@7.1.0': {}\n\n  lodash@4.0.0: {}\n",
    ),
    "bun": (
        "bun.lock",
        '{\n  "lockfileVersion": 1,\n  "packages": {\n'
        f'    "@babel/core": ["@babel/core@7.1.0", "", {{}}, "{H}"],\n'
        f'    "lodash": ["lodash@4.0.0", "", {{}}, "{H}"],\n  }}\n}}\n',
    ),
}


def _locked(root, ecosystem):
    (ctx,) = collect(root, discover(root), [ecosystem])
    return {(lp.ref.name, lp.ref.version) for lp in ctx.locked}, ctx


@pytest.mark.parametrize("kind", NPM_LOCKS)
def test_npm_family(tmp_path, kind):
    name, text = NPM_LOCKS[kind]
    locked, ctx = _locked(project(tmp_path, {"package.json": {"name": "app"}, name: text}), "npm")
    assert locked == {("@babel/core", "7.1.0"), ("lodash", "4.0.0")}
    assert ctx.gaps == [] and ctx.warnings == []


def test_binary_bun_lock_is_a_gap(tmp_path):
    root = project(tmp_path, {"package.json": {"name": "app"}, "bun.lockb": "x"})
    _, ctx = _locked(root, "npm")
    assert any("bun.lockb" in g for g in ctx.gaps)


PY_LOCKS = {
    "poetry.lock": '[[package]]\nname = "requests"\nversion = "2.32.0"\nfiles = []\n',
    "uv.lock": 'version = 1\n\n[[package]]\nname = "requests"\nversion = "2.32.0"\n'
    'source = { registry = "https://pypi.org/simple" }\n',
    "pdm.lock": '[[package]]\nname = "requests"\nversion = "2.32.0"\n',
    "pylock.toml": 'lock-version = "1.0"\n\n[[packages]]\nname = "requests"\nversion = "2.32.0"\n',
    "Pipfile.lock": '{"default": {"requests": {"version": "==2.32.0", "hashes": []}}, "develop": {}}',
}


@pytest.mark.parametrize("name", PY_LOCKS)
def test_pypi_family(tmp_path, name):
    locked, _ = _locked(project(tmp_path, {name: PY_LOCKS[name]}), "pypi")
    assert locked == {("requests", "2.32.0")}


@pytest.mark.parametrize("name", [*NPM_LOCKS, *PY_LOCKS])
def test_garbage_never_crashes(tmp_path, name):
    filename = NPM_LOCKS[name][0] if name in NPM_LOCKS else name
    for i, text in enumerate(["", "{", "\0\0", "[[package]]\nname = 3\n", "[1]", "packages:\n  x"]):
        root = project(tmp_path / str(i), {filename: text})
        collect(root, discover(root), ["npm", "pypi"])
