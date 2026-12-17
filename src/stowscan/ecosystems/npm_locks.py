"""Lockfile formats of the npm world: npm, Yarn (classic and Berry), pnpm, Bun.

pnpm and Yarn files are read line by line, relying on the fixed layout those
tools write, because Stowscan takes no runtime dependencies and the standard
library has no YAML parser. A file that does not match the layout is reported
as a coverage gap, never as clean.
"""

from __future__ import annotations

import json
import re
from collections.abc import Iterator
from typing import Any

from stowscan.core.corpus import normalize_name
from stowscan.core.models import LockedPackage, PackageRef
from stowscan.ecosystems.base import first_lines

_JSON_KEY_RE = re.compile(r'^\s*"([^"]+)"\s*:\s*[\[{]')
# npm clients fetch `github:` dependencies as tarballs from codeload.
_GIT_URL_RE = re.compile(r"^(git|github:|gitlab:|bitbucket:|https://codeload\.github\.com/)|\.git(#|$)")


def make_locked(
    name: str,
    version: str,
    lock: str,
    line: int = 0,
    url: str = "",
    integrity: str = "",
    depth: int = 1,
    install_script: bool = False,
    alias: str = "",
    outside: tuple[str, ...] = (),
) -> LockedPackage:
    return LockedPackage(
        ref=PackageRef(
            name=name,
            normalized=normalize_name(name, "npm"),
            ecosystem="npm",
            version=version,
            declared_in=lock,
            resolved_from=url,
            source="git" if _GIT_URL_RE.search(url) else "",
            alias=alias if alias != name else "",
        ),
        integrity=integrity,
        registry_url=url,
        lockfile_path=lock,
        line=line,
        depth=depth,
        has_install_script=install_script,
        outside=outside,
    )


_OUTSIDE_RE = re.compile(
    r"(?!https://registry\.(?:npmjs\.org|yarnpkg\.com)/)"
    r"(?:(?:git|github|gitlab|bitbucket|gist|https?|ssh)(?:\+[a-z]{1,10})?:\S|[\w-][\w.-]{0,60}/[\w.-]{1,100}(?:#|$))"
)


def outside_registry(meta: dict[str, Any]) -> tuple[str, ...]:
    """Dependencies of a published package that come from git or a plain address."""
    found = []
    for group in ("dependencies", "optionalDependencies"):
        needs = meta.get(group)
        if isinstance(needs, dict):
            found += [f"{name}: {spec}" for name, spec in needs.items() if _OUTSIDE_RE.match(str(spec))]
    return tuple(sorted(set(found)))


def split_locator(locator: str) -> tuple[str, str]:
    """'@scope/name@1.0.0' -> ('@scope/name', '1.0.0')."""
    at = locator.find("@", 1)
    return (locator, "") if at == -1 else (locator[:at], locator[at + 1 :])


def parse_package_lock(text: str, lock: str) -> Iterator[LockedPackage]:
    data = json.loads(text)
    if not isinstance(data, dict):
        raise ValueError("top level is not an object")
    lines = first_lines(text, _JSON_KEY_RE)

    def build(key: str, name: str, meta: dict[str, Any], depth: int, alias: str) -> LockedPackage:
        return make_locked(
            name,
            str(meta.get("version", "")),
            lock,
            lines.get(key, 0),
            str(meta.get("resolved", "")),
            str(meta.get("integrity", "")),
            depth,
            bool(meta.get("hasInstallScript")),
            alias,
            outside_registry(meta),
        )

    packages = data.get("packages")
    if isinstance(packages, dict):  # lockfileVersion 2/3
        for path, meta in sorted(packages.items()):
            # Keys outside node_modules are the project's own workspaces.
            if "node_modules/" not in path or not isinstance(meta, dict) or meta.get("link"):
                continue
            key_name = path.split("node_modules/")[-1]
            name = str(meta.get("name") or key_name)
            yield build(path, name, meta, path.count("node_modules/"), key_name)
        return

    # lockfileVersion 1: dependencies nest inside each other.
    stack: list[tuple[Any, int]] = [(data.get("dependencies"), 1)]
    while stack:
        deps, depth = stack.pop()
        if not isinstance(deps, dict):
            continue
        for key, meta in sorted(deps.items()):
            if not isinstance(meta, dict):
                continue
            name, version = key, str(meta.get("version", ""))
            if version.startswith("npm:"):
                name, version = split_locator(version[4:])
                meta = {**meta, "version": version}
            elif ":" in version and "resolved" not in meta:
                meta = {**meta, "resolved": version}  # git or URL dependency
            yield build(key, name, meta, depth, key)
            stack.append((meta.get("dependencies"), depth + 1))


_YARN_V1_FIELD_RE = re.compile(r'^\s{2}(version|resolved|integrity)\s+"?([^"\s]+)"?')
_BERRY_FIELD_RE = re.compile(r'^\s{2}(version|resolution|checksum):\s*"?([^"]*)"?\s*$')


def parse_yarn_lock(text: str, lock: str) -> Iterator[LockedPackage]:
    berry = "__metadata:" in text
    field_re = _BERRY_FIELD_RE if berry else _YARN_V1_FIELD_RE

    def build(header: str, line: int, fields: dict[str, str]) -> LockedPackage | None:
        if not header or header.startswith("__metadata"):
            return None
        wanted, spec = split_locator(header.split(",")[0].strip().strip('"'))
        version = fields.get("version", "")
        if not berry:
            name = split_locator(spec[4:])[0] if spec.startswith("npm:") else wanted
            url, integrity = fields.get("resolved", ""), fields.get("integrity", "")
            return make_locked(name, version, lock, line, url, integrity, alias=wanted)
        name, locator = split_locator(fields.get("resolution", ""))
        if not name or locator.startswith(("workspace:", "link:", "portal:", "patch:")):
            return None
        url = "" if locator.startswith("npm:") else locator
        integrity = f"berry-{fields['checksum']}" if fields.get("checksum") else ""
        return make_locked(name, version, lock, line, url, integrity, alias=wanted)

    header, start = "", 0
    fields: dict[str, str] = {}
    # The sentinel line flushes the last entry.
    for number, raw in enumerate([*text.splitlines(), "<end>"], start=1):
        if raw and not raw.startswith((" ", "\t", "#")):
            entry = build(header, start, fields)
            if entry is not None:
                yield entry
            header, start, fields = raw.rstrip().rstrip(":"), number, {}
        else:
            m = field_re.match(raw)
            if m:
                fields.setdefault(m.group(1), m.group(2))


_PNPM_KEY_RE = re.compile(r"^  ['\"]?/?(@?[^'\"\s]+?)['\"]?:\s*$")
_PNPM_FIELD_RE = re.compile(r"\b(integrity|tarball|repo):\s*['\"]?([^\s,}'\"]+)")


def _pnpm_locator(key: str) -> tuple[str, str]:
    """Handles v5 (a/1.0.0_peer), v6 (a@1.0.0(peer)) and v9 (a@1.0.0)."""
    key = key.split("(", 1)[0]
    name, version = split_locator(key)
    if not version:
        name, _, version = key.rpartition("/")
        version = version.split("_", 1)[0]
    return name, version


def parse_pnpm_lock(text: str, lock: str) -> Iterator[LockedPackage]:
    def build(key: str, line: int, body: list[str]) -> LockedPackage | None:
        name, version = _pnpm_locator(key)
        if not name or version.startswith(("link:", "file:")):
            return None
        joined = "\n".join(body)
        fields = dict(_PNPM_FIELD_RE.findall(joined))
        url = fields.get("tarball", "")
        if not url and "repo" in fields:
            url = "git+" + fields["repo"].removeprefix("git+")
        if not url and ("://" in version or version.startswith("git")):
            url = version
        script = "requiresBuild: true" in joined
        return make_locked(name, version, lock, line, url, fields.get("integrity", ""), 1, script)

    section, key, start = "", "", 0
    body: list[str] = []
    for number, raw in enumerate([*text.splitlines(), "<end>"], start=1):
        top_level = bool(raw) and not raw[0].isspace()
        m = None if top_level or section != "packages" else _PNPM_KEY_RE.match(raw)
        if top_level or m:
            entry = build(key, start, body) if key else None
            if entry is not None:
                yield entry
            key, start, body = (m.group(1) if m else ""), number, []
            if top_level:
                section = raw.split(":", 1)[0]
        elif key and len(body) < 40:
            body.append(raw)


_JSONC_RE = re.compile(r'"(?:[^"\\]|\\.)*"|//[^\n]*|/\*.*?\*/|,(?=\s*[}\]])', re.DOTALL)


def strip_jsonc(text: str) -> str:
    """Drop comments and trailing commas, leaving strings untouched."""
    # Comments go first: one between a comma and a bracket would otherwise
    # hide the trailing comma from the second pass.
    without = _JSONC_RE.sub(lambda m: m.group() if m.group()[0] in '",' else "", text)
    return _JSONC_RE.sub(lambda m: m.group() if m.group()[0] == '"' else "", without)


def parse_bun_lock(text: str, lock: str) -> Iterator[LockedPackage]:
    data = json.loads(strip_jsonc(text))
    if not isinstance(data, dict):
        raise ValueError("top level is not an object")
    lines = first_lines(text, _JSON_KEY_RE)
    packages = data.get("packages")
    if not isinstance(packages, dict):
        return
    for key, entry in sorted(packages.items()):
        if not isinstance(entry, list) or not entry:
            continue
        name, version = split_locator(str(entry[0]))
        if version.startswith(("workspace:", "link:", "file:")):
            continue
        strings = [e for e in entry[1:] if isinstance(e, str)]
        if ":" in version:
            url = version  # git, github: or tarball URL
        else:
            url = strings[0] if strings and "://" in strings[0] else ""
        hashes = [s for s in strings if s.startswith(("sha512-", "sha256-", "sha1-"))]
        # "a/b" is b nested under a; a scope adds a slash of its own.
        depth = key.count("/") + 1 - key.count("@")
        yield make_locked(name, version, lock, lines.get(key, 0), url, hashes[0] if hashes else "", depth)
