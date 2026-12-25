"""npm ecosystem: package.json, every common lockfile, install hooks, and the
hooks of packages already installed in node_modules."""

from __future__ import annotations

import json
import os
import re
from collections.abc import Iterator, Sequence
from pathlib import Path
from typing import Any

from stowscan.core.corpus import normalize_name
from stowscan.core.models import InstallScript, PackageRef, ScanContext
from stowscan.ecosystems import npm_locks
from stowscan.ecosystems.approvals import from_manifest
from stowscan.ecosystems.base import (
    MAX_SCRIPT_BYTES,
    Ecosystem,
    is_link,
    malformed_finding,
    read_text_capped,
    rel,
)
from stowscan.ecosystems.hooks import expand_npm_run, follow, gyp_commands

# Hooks that run when someone installs the project itself ...
_PROJECT_HOOKS = (
    "preinstall", "install", "postinstall", "prepublish",
    "preprepare", "prepare", "postprepare",
)  # fmt: skip
# ... and when a package is installed as a dependency.
_DEPENDENCY_HOOKS = ("preinstall", "install", "postinstall")

_DEP_SECTIONS = ("dependencies", "devDependencies", "optionalDependencies")

_LOCK_PARSERS = {
    "package-lock.json": npm_locks.parse_package_lock,
    "npm-shrinkwrap.json": npm_locks.parse_package_lock,
    "yarn.lock": npm_locks.parse_yarn_lock,
    "pnpm-lock.yaml": npm_locks.parse_pnpm_lock,
    "bun.lock": npm_locks.parse_bun_lock,
}

_LOCAL_PREFIXES = (
    "file:", "link:", "workspace:", "portal:", "catalog:", "patch:", "./", "../", "~/", "/",
)  # fmt: skip
_GIT_PREFIXES = ("git", "gist:", "bitbucket:", "ssh:")
_GITHUB_SHORTHAND_RE = re.compile(r"^[\w.-]+/[\w.-]+(#.*)?$")
_INLINE_JS_RE = re.compile(r"\b(?:node|bun|deno)\b.*\s(?:-e|-p|--eval|--print|eval)\s")

_MAX_INSTALLED = 50_000
_MAX_NAMED = 8  # names listed in a gap message before "and N more"


def classify_spec(spec: str) -> str:
    """'' for a registry range, else 'alias', 'local', 'git' or 'url'."""
    spec = spec.strip()
    if spec.startswith("npm:"):
        return "alias"
    if spec.startswith(_LOCAL_PREFIXES):
        return "local"
    if spec.startswith(_GIT_PREFIXES) or re.search(r"\.git(#|$)", spec):
        return "git"
    if spec.startswith(("http://", "https://")):
        return "url"
    if _GITHUB_SHORTHAND_RE.match(spec):
        return "git"
    return ""


def declared_ref(name: str, spec: str, manifest: str) -> PackageRef | None:
    """The dependency a package.json entry really refers to."""
    kind = classify_spec(spec)
    if kind == "local":
        return None  # part of this project, not a dependency on anyone
    alias = ""
    if kind == "alias":
        alias = name
        name, spec = npm_locks.split_locator(spec[4:])
    direct = kind in ("git", "url")
    return PackageRef(
        name=name,
        normalized=normalize_name(name, "npm"),
        ecosystem="npm",
        version=spec,
        declared_in=manifest,
        resolved_from=spec if direct else "",
        source=kind if direct else "",
        alias=alias,
    )


class NpmEcosystem(Ecosystem):
    name = "npm"
    manifest_names = ("package.json",)

    def __init__(self) -> None:
        # (manifest path, parsed manifest, text) queued for hook extraction
        self._pending: list[tuple[Path, dict, str]] = []

    # -- discovery ----------------------------------------------------------

    def discover(self, root: Path, files: list[Path]) -> list[Path]:
        return [f for f in files if f.name == "package.json"]

    def discover_lockfiles(self, root: Path, files: list[Path]) -> list[Path]:
        return [f for f in files if f.name in _LOCK_PARSERS or f.name == "bun.lockb"]

    # -- manifest -----------------------------------------------------------

    def parse_manifest(self, path: Path, ctx: ScanContext) -> None:
        text = read_text_capped(path, ctx)
        if text is None:
            return
        try:
            data = json.loads(text)
            if not isinstance(data, dict):
                raise ValueError("top level is not an object")
        except (ValueError, RecursionError) as exc:
            ctx.findings.append(malformed_finding(ctx, path, str(exc)))
            return
        manifest = rel(path, ctx)
        for section in _DEP_SECTIONS:
            deps = data.get(section)
            if not isinstance(deps, dict):
                continue
            for name, spec in sorted(deps.items()):
                ref = declared_ref(str(name), str(spec), manifest)
                if ref is not None:
                    ctx.declared.append(ref)
        # These replace the declared range, so the lockfile is right to differ.
        folder = manifest.rpartition("/")[0]
        for section in ("resolutions", "overrides"):
            forced = data.get(section)
            for name in forced if isinstance(forced, dict) else {}:
                name = str(name).removeprefix("**/")
                ctx.unlocked.add((folder, normalize_name(name.partition("@npm:")[0], "npm")))
        ctx.approvals += from_manifest(data, text, manifest)
        self._pending.append((path, data, text))

    # -- lockfiles ----------------------------------------------------------

    def parse_lockfile(self, path: Path, ctx: ScanContext) -> None:
        lock = rel(path, ctx)
        if path.name == "bun.lockb":
            if not (path.parent / "bun.lock").is_file():
                ctx.unread.add(lock)
                ctx.gaps.append(f"{lock} is binary; run `bun install --save-text-lockfile` to make it readable")
            return
        text = read_text_capped(path, ctx)
        if text is None:
            return
        try:
            entries = list(_LOCK_PARSERS[path.name](text, lock))
        except (ValueError, RecursionError) as exc:
            ctx.findings.append(malformed_finding(ctx, path, str(exc)))
            return
        ctx.locked.extend(entries)
        if not entries and path.suffix != ".json" and "resol" in text and "@workspace:" not in text:
            ctx.unread.add(lock)
            ctx.gaps.append(f"{lock} has an unrecognized layout and was not analyzed")

    # -- install scripts ----------------------------------------------------

    def iter_install_scripts(self, ctx: ScanContext) -> None:
        for path, data, text in self._pending:
            manifest = rel(path, ctx)
            name = str(data.get("name", "")) or manifest
            ref = PackageRef(name, normalize_name(name, "npm"), "npm", declared_in=manifest)
            self._extract_hooks(path, data, text, ref, _PROJECT_HOOKS, ctx, installed=False)
        self._pending.clear()

    def _extract_hooks(
        self,
        path: Path,
        data: dict,
        text: str,
        ref: PackageRef,
        hooks: Sequence[str],
        ctx: ScanContext,
        installed: bool,
    ) -> None:
        manifest = rel(path, ctx)
        scripts = data.get("scripts")
        scripts = scripts if isinstance(scripts, dict) else {}

        def add(source: str, language: str, origin: str, file_path: str, line: int = 0) -> None:
            ctx.install_scripts.append(
                InstallScript("npm", ref, file_path, source, language, origin, line)
            )

        for hook in hooks:
            command = scripts.get(hook)
            if not isinstance(command, str) or not command.strip():
                continue
            m = re.search(rf'"{hook}"\s*:', text)
            line = text.count("\n", 0, m.start()) + 1 if m else 0
            for part in expand_npm_run(command, scripts):
                add(part, "shell", hook, manifest, line)
                if _INLINE_JS_RE.search(part):  # `node -e "..."` is JavaScript too
                    add(part, "js", hook, manifest, line)
                ctx.install_scripts.extend(
                    follow(part, path.parent, ref, hook, manifest, ctx, report_missing=not installed)
                )

        # npm runs `node-gyp rebuild` by itself when binding.gyp is present,
        # and gyp files can execute commands through <!(...) expansions.
        gyp = path.parent / "binding.gyp"
        if gyp.is_file() and not (scripts.get("preinstall") or scripts.get("install")):
            source = read_text_capped(gyp, ctx)
            if source:
                origin = "implicit node-gyp rebuild"
                add(source[:MAX_SCRIPT_BYTES], "shell", origin, rel(gyp, ctx))
                for command in gyp_commands(source):
                    ctx.install_scripts.extend(
                        follow(command, path.parent, ref, origin, rel(gyp, ctx), ctx, report_missing=False)
                    )

    # -- node_modules -------------------------------------------------------

    def scan_installed(self, dirs: Sequence[Path], ctx: ScanContext) -> None:
        for modules in dirs:
            if modules.name == "node_modules":
                self._scan_node_modules(modules, ctx)

        analyzed = {ref.normalized for ref in ctx.installed}
        unseen = sorted(
            {
                lp.ref.name
                for lp in ctx.locked
                if lp.has_install_script and lp.ref.normalized not in analyzed
            }
        )
        if unseen:
            more = f" and {len(unseen) - _MAX_NAMED} more" if len(unseen) > _MAX_NAMED else ""
            ctx.gaps.append(
                f"install scripts not read for {len(unseen)} locked package(s): "
                f"{', '.join(unseen[:_MAX_NAMED])}{more}. Run `npm ci --ignore-scripts`, then scan again"
            )

    def _add_main(self, folder: Path, data: dict[str, Any], ref: PackageRef, ctx: ScanContext) -> None:
        """The main file runs when the package is first used, if not at install."""
        path = _main_file(folder, data)
        source = read_text_capped(path, ctx) if path else None
        if path and source:
            ctx.install_scripts.append(
                InstallScript(
                    ecosystem="npm",
                    package=ref,
                    file_path=rel(path, ctx),
                    source=source[:MAX_SCRIPT_BYTES],
                    language="js",
                    origin="runs on import",
                    trigger="import",
                )
            )

    def _scan_node_modules(self, modules: Path, ctx: ScanContext) -> None:
        for folder in _iter_packages(modules):
            if len(ctx.installed) >= _MAX_INSTALLED:
                ctx.gaps.append(f"over {_MAX_INSTALLED} installed npm packages; the rest was not read")
                return
            manifest = folder / "package.json"
            text = read_text_capped(manifest, ctx)
            if text is None:
                continue
            try:
                data = json.loads(text)
            except (ValueError, RecursionError):
                data = None
            if not isinstance(data, dict):
                ctx.gaps.append(f"{rel(manifest, ctx)} did not parse")
                continue
            name = str(data.get("name", "")) or folder.name
            ref = PackageRef(
                name=name,
                normalized=normalize_name(name, "npm"),
                ecosystem="npm",
                version=str(data.get("version", "")),
                declared_in=rel(manifest, ctx),
            )
            ctx.installed.append(ref)
            if outside := npm_locks.outside_registry(data):
                ctx.outside.append((ref, outside, rel(manifest, ctx)))
            self._extract_hooks(manifest, data, text, ref, _DEPENDENCY_HOOKS, ctx, installed=True)
            self._add_main(folder, data, ref, ctx)


def _main_file(folder: Path, data: dict[str, Any]) -> Path | None:
    """The file `require(name)` runs, resolved the way Node does it."""
    main = data.get("main")
    name = main if isinstance(main, str) and main.strip() else "index.js"
    for candidate in (name, f"{name}.js", f"{name}/index.js", "index.js"):
        path = folder / candidate
        try:
            if path.is_file() and path.resolve().is_relative_to(folder.resolve()):
                return path
        except (OSError, ValueError):
            continue
    return None


def _iter_packages(modules: Path) -> Iterator[Path]:
    """Package folders under node_modules, nested ones included. Links are
    skipped: pnpm's point into .pnpm, which is visited directly."""
    stack = [modules]
    while stack:
        current = stack.pop()
        try:
            entries = sorted(os.scandir(current), key=lambda e: e.name, reverse=True)
        except OSError:
            continue
        for entry in entries:
            if not entry.is_dir(follow_symlinks=False) or is_link(entry):
                continue
            path = Path(entry.path)
            if entry.name == ".pnpm":
                stack.extend(
                    store / "node_modules"
                    for store in sorted(path.iterdir())
                    if (store / "node_modules").is_dir()
                )
            elif entry.name.startswith("@") and current.name == "node_modules":
                stack.append(path)
            elif not entry.name.startswith("."):
                if (path / "package.json").is_file():
                    yield path
                if (path / "node_modules").is_dir():
                    stack.append(path / "node_modules")
