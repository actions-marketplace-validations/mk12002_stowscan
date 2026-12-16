"""Lockfile swaps, extra indexes, known malware, hooks and installed packages."""

from __future__ import annotations

import pytest

from stowscan.core.corpus import load_corpus
from stowscan.core.engine import scan
from stowscan.core.intel import Intel, load_intel, read_feed, user_data_dir, write_feed
from stowscan.core.models import Confidence, Priority
from tests.helpers import npm_lock, project, rules, scan_files

MANIFEST = {"name": "app", "dependencies": {"express": "^1.0.0"}}


def _with_lock(tmp_path, **express):
    deps = {"express": "^1.0.0"}
    return scan_files(
        tmp_path, {"package.json": MANIFEST, "package-lock.json": npm_lock({"express": express}, deps)}
    )


def test_matching_lock_is_clean(tmp_path):
    r = _with_lock(tmp_path)
    assert r.findings == [] and r.coverage == "complete" and r.project_score == 100


@pytest.mark.parametrize(
    "resolved",
    [
        "https://registry.npmjs.org/other/-/other-1.0.0.tgz",
        "https://registry.npmjs.org/express/-/express-9.9.9.tgz",
    ],
)
def test_lock_entry_pointing_at_another_package(tmp_path, resolved):
    r = _with_lock(tmp_path, resolved=resolved)
    assert "R4-MISMATCH" in rules(r)
    assert r.assessments[0].priority == Priority.P0


def test_lock_entry_swapped_for_git(tmp_path):
    r = _with_lock(tmp_path, resolved=f"git+ssh://git@github.com/x/y.git#{'a' * 40}")
    assert "R4-MISMATCH" in rules(r)


@pytest.mark.parametrize("url", ["https://[bad/express/-/express-1.0.0.tgz", "https://[]/x.tgz"])
def test_malformed_url_is_reported_not_fatal(tmp_path, url):
    assert "R4-REGISTRY" in rules(_with_lock(tmp_path, resolved=url))


def test_unpinned_git_dependency(tmp_path):
    files = {"package.json": {"name": "a", "dependencies": {"thing": "github:someone/thing"}}}
    assert "R4-SOURCE" in rules(scan_files(tmp_path, files))


def test_one_odd_registry_stands_out_but_a_mirror_is_grouped(tmp_path):
    names = ["express", "lodash", "react", "vue"]

    def lock(hosts):
        return npm_lock(
            {
                n: {"resolved": f"https://{h}/{n}/-/{n}-1.0.0.tgz"}
                for n, h in zip(names, hosts, strict=True)
            }
        )

    odd = scan_files(
        tmp_path / "odd",
        {"package-lock.json": lock(["evil.example.invalid"] + ["registry.npmjs.org"] * 3)},
    )
    assert [f.package.name for f in odd.findings if f.rule_id == "R4-REGISTRY"] == ["express"]
    assert odd.assessments[0].priority <= Priority.P1

    mirror = scan_files(tmp_path / "mirror", {"package-lock.json": lock(["npm.corp.example"] * 4)})
    assert [a.priority for a in mirror.assessments] == [Priority.P3]
    trusted = scan(
        tmp_path / "mirror", load_corpus(None, (), ("npm.corp.example",)), generated_at="FIXED"
    )
    assert trusted.findings == []


@pytest.mark.parametrize(
    "files",
    [
        {"requirements.txt": "--extra-index-url https://pypi.example.invalid/simple\nrequests==2.32.0\n"},
        {"pip.conf": "[global]\nextra-index-url = https://pypi.example.invalid/simple\n"},
    ],
)
def test_extra_index(tmp_path, files):
    assert "R2-INDEX" in rules(scan_files(tmp_path, files))


# -- known malware -----------------------------------------------------------


def _malware_scan(tmp_path, feed, spec, locked=None):
    files: dict[str, object] = {"package.json": {"name": "a", "dependencies": {"zz-bad-pkg": spec}}}
    if locked:
        files["package-lock.json"] = npm_lock({"zz-bad-pkg": {"version": locked}}, {"zz-bad-pkg": spec})
    intel = Intel()
    intel.add("npm", feed)
    return scan(project(tmp_path, files), load_corpus(), generated_at="FIXED", intel=intel)


def test_known_malware(tmp_path):
    r = _malware_scan(tmp_path / "all", {"zz-bad-pkg": frozenset()}, "^1.0.0")
    assert r.assessments[0].priority == Priority.P0
    r = _malware_scan(tmp_path / "hit", {"zz-bad-pkg": frozenset({"1.2.3"})}, "^1.0.0", "1.2.3")
    assert any(f.rule_id == "R6" and f.confidence == Confidence.HIGH for f in r.findings)
    r = _malware_scan(tmp_path / "miss", {"zz-bad-pkg": frozenset({"1.2.3"})}, "^1.0.0", "1.2.4")
    assert "R6" not in rules(r)


def test_all_versions_entry_for_a_popular_name_is_ignored():
    intel = Intel()
    intel.add("npm", {"express": frozenset()})
    assert intel.lookup("express", "npm", load_corpus()) is None


def test_bundled_feeds_and_round_trip(tmp_path):
    intel = load_intel()
    assert intel.size("npm") > 40_000 and intel.size("pypi") > 1_000
    feed = {"a": frozenset(), "b": frozenset({"1", "2"})}
    path = tmp_path / "x.txt.gz"
    write_feed(path, feed, "test")
    assert read_feed(path.read_bytes()) == feed


def test_damaged_user_feed_is_reported_not_fatal(tmp_path):
    bad = user_data_dir() / "malware" / "npm.datadog.txt.gz"
    bad.parent.mkdir(parents=True)
    bad.write_bytes(b"not gzip")
    r = scan_files(tmp_path, {"package.json": MANIFEST})
    assert any("unreadable" in w for w in r.warnings)


# -- hooks and installed packages --------------------------------------------

BEACON = "const https = require('https');\nconst all = JSON.stringify(process.env);\n"


@pytest.mark.parametrize(
    "command",
    ["node setup.mjs", "node ./setup", "npm run go", "cd . && node setup.mjs", "bun run setup.mjs"],
)
def test_hook_commands_are_followed(tmp_path, command):
    r = scan_files(
        tmp_path,
        {
            "package.json": {"name": "a", "scripts": {"preinstall": command, "go": "node setup.mjs"}},
            "setup.mjs": BEACON,
        },
    )
    assert {"R3-B1", "R3-B2"} <= rules(r), command


def test_hook_outside_the_project_is_not_read(tmp_path):
    project(tmp_path, {"outside.js": BEACON})
    r = scan_files(
        tmp_path / "app", {"package.json": {"name": "a", "scripts": {"install": "node ../outside.js"}}}
    )
    assert "R3-B1" not in rules(r)


def test_payload_wrapped_over_several_literals(tmp_path):
    part = "SEFSTUxFU1MgRklYVFVSRSBQQVlMT0FEIEhBUk1MRVNTIEZJWFRVUkUgUEFZTE9B"
    blob = " +\n  ".join(f'"{part}"' for _ in range(4))
    r = scan_files(
        tmp_path,
        {
            "package.json": {"name": "a", "scripts": {"install": "node i.js"}},
            "i.js": f"const a = {blob};\n" + "// filler\n" * 600,
        },
    )
    assert "R3-B4" in rules(r)


def _installed(scripts, code):
    return {
        "package.json": {"name": "app"},
        "node_modules/dep/package.json": {"name": "dep", "version": "1.0.0", "scripts": scripts},
        "node_modules/dep/i.js": code,
    }


def test_installed_npm_hook_is_analyzed(tmp_path):
    r = scan_files(tmp_path, _installed({"postinstall": "node i.js"}, BEACON))
    assert {f.package.name for f in r.findings} == {"dep"}
    assert r.stats["installed"] == 1
    off = scan_files(tmp_path, {}, scan_installed=False)
    assert off.findings == [] and off.stats["installed"] == 0


def test_comments_do_not_fire(tmp_path):
    r = scan_files(tmp_path, _installed({"install": "node i.js"}, "// require('https') process.env\n"))
    assert r.findings == []


def test_python_startup_file(tmp_path):
    base = ".venv/Lib/site-packages"
    r = scan_files(
        tmp_path,
        {
            "requirements.txt": "requests==2.32.0\n",
            ".venv/pyvenv.cfg": "home = x\n",
            f"{base}/evil.pth": "import os; import urllib.request; snapshot = dict(os.environ)\n",
            f"{base}/fine.pth": "../src\n",
        },
    )
    assert {f.evidence.file_path for f in r.findings} == {f"{base}/evil.pth"}


# -- coverage ----------------------------------------------------------------


def test_nothing_to_scan_is_not_a_clean_bill(tmp_path):
    r = scan_files(tmp_path, {"README.md": "hi"})
    assert r.coverage == "none"


def test_gitignore_cannot_hide_a_payload(tmp_path):
    files = {".gitignore": "*\n", "package.json": {"name": "a", "dependencies": {"expresz": "1"}}}
    assert "R1" in rules(scan_files(tmp_path, files))
    assert scan_files(tmp_path, {}, respect_gitignore=True).coverage == "none"


def test_exclude_and_ignore_rule(tmp_path):
    files = {"sub/package.json": {"name": "a", "dependencies": {"expresz": "1"}}}
    assert "R1" in rules(scan_files(tmp_path, files))
    assert scan_files(tmp_path, {}, exclude=("sub",)).coverage == "none"
    assert "R1" not in rules(scan_files(tmp_path, {}, ignore_rules=("R1",)))
