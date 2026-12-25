"""Cargo ecosystem parser: Cargo.toml, Cargo.lock, and static analysis of the
two kinds of code that run while a crate compiles: build.rs and procedural
macros."""

from __future__ import annotations

import re
import tomllib
from pathlib import Path

from stowscan.core.corpus import normalize_name
from stowscan.core.models import InstallScript, LockedPackage, PackageRef, ScanContext
from stowscan.ecosystems.base import (
    MAX_SCRIPT_BYTES,
    Ecosystem,
    first_lines,
    is_file,
    malformed_finding,
    read_text_capped,
    rel,
    resolve_within_root,
)

_DEP_SECTIONS = ("dependencies", "dev-dependencies", "build-dependencies")
_MAX_MACRO_FILES = 60
_NAME_RE = re.compile(r'^name = "([^"]+)"')


def _declared_ref(key: str, spec: object, manifest: str) -> PackageRef | None:
    name, version, git = key, "", ""
    if isinstance(spec, str):
        version = spec
    elif isinstance(spec, dict):
        if "path" in spec or spec.get("workspace"):
            return None  # local, or declared once in the workspace root
        version = str(spec.get("version", ""))
        name = str(spec.get("package", key))  # `log = { package = "other" }`
        if spec.get("git"):
            git = f"git+{spec['git']}" + (f"#{spec['rev']}" if spec.get("rev") else "")
    return PackageRef(
        name=name,
        normalized=normalize_name(name, "cargo"),
        ecosystem="cargo",
        version=version,
        declared_in=manifest,
        resolved_from=git,
        source="git" if git else "",
        alias=key if key != name else "",
    )


class CargoEcosystem(Ecosystem):
    name = "cargo"
    manifest_names = ("Cargo.toml",)

    def __init__(self) -> None:
        self._compile_time: list[tuple[Path, PackageRef, str]] = []

    def discover(self, root: Path, files: list[Path]) -> list[Path]:
        return [f for f in files if f.name == "Cargo.toml"]

    def discover_lockfiles(self, root: Path, files: list[Path]) -> list[Path]:
        return [f for f in files if f.name == "Cargo.lock"]

    def parse_manifest(self, path: Path, ctx: ScanContext) -> None:
        text = read_text_capped(path, ctx)
        if text is None:
            return
        manifest_rel = rel(path, ctx)
        try:
            data = tomllib.loads(text)
        except (tomllib.TOMLDecodeError, RecursionError) as exc:
            ctx.findings.append(malformed_finding(ctx, path, str(exc)))
            return

        own_name = ""
        package = data.get("package")
        if isinstance(package, dict):
            own_name = str(package.get("name", ""))
        own_ref = PackageRef(
            name=own_name or manifest_rel,
            normalized=normalize_name(own_name or manifest_rel, "cargo"),
            ecosystem="cargo",
            declared_in=manifest_rel,
        )

        tables = [data.get(section) for section in _DEP_SECTIONS]
        workspace = data.get("workspace")
        if isinstance(workspace, dict):
            tables.append(workspace.get("dependencies"))
        targets = data.get("target")
        for target in targets.values() if isinstance(targets, dict) else []:
            if isinstance(target, dict):
                tables += [target.get(section) for section in _DEP_SECTIONS]
        patches = data.get("patch")
        for patch in patches.values() if isinstance(patches, dict) else []:
            tables.append(patch)  # [patch.crates-io] silently swaps a crate

        for deps in tables:
            if not isinstance(deps, dict):
                continue
            for key, spec in sorted(deps.items()):
                ref = _declared_ref(str(key), spec, manifest_rel)
                if ref is not None:
                    ctx.declared.append(ref)

        # Queue build.rs (explicit `build = "..."` or the conventional file).
        build_file = "build.rs"
        if isinstance(package, dict) and isinstance(package.get("build"), str):
            build_file = package["build"]
        build_path = path.parent / build_file
        try:
            exists = build_path.is_file()
        except OSError:
            exists = False
        if exists:
            self._compile_time.append((build_path, own_ref, "build.rs"))
        library = data.get("lib")
        if isinstance(library, dict) and (library.get("proc-macro") or library.get("proc_macro")):
            self._queue_proc_macro(path.parent, str(library.get("path") or "src/lib.rs"), own_ref, ctx)

    def _queue_proc_macro(self, crate: Path, entry: str, ref: PackageRef, ctx: ScanContext) -> None:
        """The compiler loads a procedural macro and runs it on every build."""
        entry_path = resolve_within_root(crate / entry, ctx)
        if entry_path is None:
            return
        files = [entry_path] if is_file(entry_path) else []
        try:
            others = sorted(p for p in entry_path.parent.rglob("*.rs") if p != entry_path)
        except OSError:
            others = []
        files += [p for p in others if is_file(p) and resolve_within_root(p, ctx) is not None]
        if len(files) > _MAX_MACRO_FILES:
            ctx.gaps.append(
                f"procedural macro '{ref.name}' has {len(files)} files; read {_MAX_MACRO_FILES}"
            )
        self._compile_time += [(p, ref, "procedural macro") for p in files[:_MAX_MACRO_FILES]]

    def parse_lockfile(self, path: Path, ctx: ScanContext) -> None:
        text = read_text_capped(path, ctx)
        if text is None:
            return
        try:
            data = tomllib.loads(text)
        except (tomllib.TOMLDecodeError, RecursionError) as exc:
            ctx.findings.append(malformed_finding(ctx, path, str(exc)))
            return
        lock_rel = rel(path, ctx)
        lines = first_lines(text, _NAME_RE)
        packages = data.get("package", [])
        if isinstance(packages, list):
            for pkg in packages:
                if not isinstance(pkg, dict) or "name" not in pkg:
                    continue
                name = str(pkg["name"])
                source = str(pkg.get("source", ""))
                if not source:
                    continue  # a workspace member or path dependency
                ctx.locked.append(
                    LockedPackage(
                        ref=PackageRef(
                            name=name,
                            normalized=normalize_name(name, "cargo"),
                            ecosystem="cargo",
                            version=str(pkg.get("version", "")),
                            declared_in=lock_rel,
                            resolved_from=source,
                            source="git" if source.startswith("git+") else "",
                        ),
                        integrity=str(pkg.get("checksum", "")),
                        registry_url=source,
                        lockfile_path=lock_rel,
                        line=lines.get(name, 0),
                        depth=1,
                    )
                )

    def iter_install_scripts(self, ctx: ScanContext) -> None:
        for build_path, own_ref, origin in self._compile_time:
            source = read_text_capped(build_path, ctx)
            if source is None:
                continue
            ctx.install_scripts.append(
                InstallScript(
                    ecosystem="cargo",
                    package=own_ref,
                    file_path=rel(build_path, ctx),
                    source=source[:MAX_SCRIPT_BYTES],
                    language="rust",
                    origin=origin,
                    full_size=len(source),
                )
            )
        self._compile_time.clear()
