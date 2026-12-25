"""PyPI ecosystem: requirements files, pyproject.toml, setup.py/setup.cfg,
Pipfile, the common lockfiles, and startup code in installed environments.

setup.py is parsed with `ast`, never imported or executed.
"""

from __future__ import annotations

import ast
import configparser
import json
import os
import re
import tomllib
import warnings
from collections.abc import Iterator, Sequence
from dataclasses import replace
from pathlib import Path
from typing import Any
from urllib.parse import unquote

from stowscan.core.corpus import normalize_name
from stowscan.core.models import (
    Confidence,
    Evidence,
    Finding,
    InstallScript,
    LockedFile,
    LockedPackage,
    PackageIndex,
    PackageRef,
    ScanContext,
    Severity,
    content_digest,
)
from stowscan.ecosystems.base import (
    MAX_SCRIPT_BYTES,
    Ecosystem,
    first_lines,
    is_file,
    is_link,
    malformed_finding,
    read_text_capped,
    rel,
    resolve_within_root,
)
from stowscan.ecosystems.hooks import follow, python_imports

# A PEP 508 requirement: name, extras, then a version, a URL, or a marker.
_REQ_RE = re.compile(
    r"^(?P<name>[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?)\s*(?:\[[^\]]*\])?\s*"
    r"(?:@\s*(?P<url>[^\s;]+)|(?P<spec>\(?\s*[=<>!~][^;]*))?\s*(?:;.*)?$"
)
_EGG_RE = re.compile(r"[#&]egg=([A-Za-z0-9._-]+)")
_INDEX_OPTION_RE = re.compile(
    r"^(?P<opt>--extra-index-url|--index-url|-i|--find-links|-f|--trusted-host)[\s=]+(?P<value>\S+)"
)
_INDEX_KINDS = {
    "--extra-index-url": "extra-index",
    "--index-url": "index",
    "-i": "index",
    "--find-links": "find-links",
    "-f": "find-links",
    "--trusted-host": "trusted-host",
}
_INCLUDE_RE = re.compile(r"^(?:-r|--requirement|-c|--constraint)[\s=]+(\S+)")
_VCS_PREFIXES = ("git+", "hg+", "svn+", "bzr+")
_TOML_NAME_RE = re.compile(r'^name = "([^"]+)"')

_TOML_LOCKS = {"poetry.lock", "uv.lock", "pdm.lock"}
_MAX_INCLUDES = 50


def _source_of(url: str) -> str:
    if not url or url.startswith((".", "/", "file:")):
        return ""
    return "git" if url.startswith((*_VCS_PREFIXES, "git:")) or ".git@" in url else "url"


def parse_requirement(text: str) -> tuple[str, str, str] | None:
    """One PEP 508 string -> (name, version spec, url)."""
    m = _REQ_RE.match(text.strip())
    if not m:
        return None
    return m.group("name"), (m.group("spec") or "").strip(" ()"), m.group("url") or ""


class PypiEcosystem(Ecosystem):
    name = "pypi"
    manifest_names = ("requirements.txt", "pyproject.toml", "setup.py", "setup.cfg", "Pipfile")

    def __init__(self) -> None:
        self._setup_py_paths: list[Path] = []
        self._build_code: list[tuple[Path, str, Path]] = []  # (file, why it runs, pyproject.toml)
        self._requirements_seen: set[Path] = set()

    # -- discovery ----------------------------------------------------------

    def discover(self, root: Path, files: list[Path]) -> list[Path]:
        return [f for f in files if f.name in self.manifest_names or self._is_requirements(f)]

    @staticmethod
    def _is_requirements(path: Path) -> bool:
        lower = path.name.lower()
        return path.suffix in (".txt", ".in") and (
            "requirements" in lower or lower.startswith("constraints") or path.parent.name == "requirements"
        )

    def discover_lockfiles(self, root: Path, files: list[Path]) -> list[Path]:
        return [
            f
            for f in files
            if f.name in _TOML_LOCKS
            or f.name == "Pipfile.lock"
            or (f.name.startswith("pylock.") and f.suffix == ".toml")
        ]

    # -- manifests ----------------------------------------------------------

    def parse_manifest(self, path: Path, ctx: ScanContext) -> None:
        if path.name == "setup.py":
            self._setup_py_paths.append(path)
        elif path.name in ("pyproject.toml", "Pipfile"):
            self._parse_toml_manifest(path, ctx)
        elif path.name == "setup.cfg":
            self._parse_setup_cfg(path, ctx)
        else:
            self._parse_requirements(path, ctx)

    def _declare(
        self, ctx: ScanContext, manifest: str, name: str, spec: str = "", url: str = ""
    ) -> None:
        source = _source_of(url)
        if url and not source:
            return  # a local path: part of this project
        ctx.declared.append(
            PackageRef(
                name=name,
                normalized=normalize_name(name, "pypi"),
                ecosystem="pypi",
                version=spec,
                declared_in=manifest,
                resolved_from=url,
                source=source,
            )
        )

    def _declare_strings(self, ctx: ScanContext, manifest: str, deps: object) -> None:
        for dep in deps if isinstance(deps, list) else []:
            parsed = parse_requirement(dep) if isinstance(dep, str) else None
            if parsed:
                self._declare(ctx, manifest, *parsed)

    def _parse_requirements(self, path: Path, ctx: ScanContext) -> None:
        resolved = resolve_within_root(path, ctx)
        if resolved is not None:
            if resolved in self._requirements_seen or len(self._requirements_seen) >= _MAX_INCLUDES:
                return
            self._requirements_seen.add(resolved)
        text = read_text_capped(path, ctx)
        if text is None:
            return
        manifest = rel(path, ctx)
        pending = ""
        for number, raw in enumerate(text.splitlines(), start=1):
            joined = pending + raw
            if joined.endswith("\\"):  # `--hash=...` lists continue over lines
                pending = joined[:-1] + " "
                continue
            pending = ""
            line = re.split(r"(?:^|\s)#", joined, maxsplit=1)[0].strip()
            if not line:
                continue
            option = _INDEX_OPTION_RE.match(line)
            include = _INCLUDE_RE.match(line)
            if option:
                kind = _INDEX_KINDS[option.group("opt")]
                ctx.indexes.append(PackageIndex(option.group("value"), kind, manifest, number))
            elif include:
                self._follow_include(path, include.group(1), ctx)
            elif line.startswith(("-e ", "--editable", *_VCS_PREFIXES, "http://", "https://")):
                url = re.sub(r"^(-e|--editable)[\s=]+", "", line).split(" ")[0]
                egg = _EGG_RE.search(url)
                if _source_of(url):
                    name = egg.group(1) if egg else url.split("#")[0].split("@")[0].rsplit("/", 1)[-1].removesuffix(".git")
                    self._declare(ctx, manifest, name, url=url)
            elif not line.startswith("-"):
                parsed = parse_requirement(line.split(" --hash")[0].strip())
                if parsed:
                    self._declare(ctx, manifest, *parsed)

    def _follow_include(self, path: Path, target: str, ctx: ScanContext) -> None:
        included = resolve_within_root(path.parent / target, ctx)
        if included is None or "://" in target:
            ctx.gaps.append(f"{rel(path, ctx)} includes '{target}', which is outside the project")
        elif is_file(included):
            self._parse_requirements(included, ctx)
        else:
            ctx.gaps.append(f"{rel(path, ctx)} includes '{target}', which does not exist")

    def _parse_toml_manifest(self, path: Path, ctx: ScanContext) -> None:
        data = self._load_toml(path, ctx)
        if data is None:
            return
        manifest = rel(path, ctx)
        if path.name == "Pipfile":
            self._parse_tool_tables(ctx, manifest, [data.get("packages"), data.get("dev-packages")])
            self._add_indexes(ctx, manifest, data.get("source"))
            return

        project = _table(data, "project")
        self._declare_strings(ctx, manifest, project.get("dependencies"))
        for group in _table(project, "optional-dependencies").values():
            self._declare_strings(ctx, manifest, group)
        for group in _table(data, "dependency-groups").values():  # PEP 735
            self._declare_strings(ctx, manifest, group)
        # Build requirements are installed and run before anything else.
        normal = {d.normalized for d in ctx.declared if d.declared_in == manifest}
        before = len(ctx.declared)
        self._declare_strings(ctx, manifest, _table(data, "build-system").get("requires"))
        self._queue_build_code(path, data, ctx)
        folder = manifest.rpartition("/")[0]
        ctx.unlocked |= {(folder, d.normalized) for d in ctx.declared[before:] if d.normalized not in normal}

        poetry = _table(data, "tool", "poetry")
        tables = [poetry.get("dependencies"), poetry.get("dev-dependencies")]
        tables += [g.get("dependencies") for g in _table(poetry, "group").values() if isinstance(g, dict)]
        self._parse_tool_tables(ctx, manifest, tables)
        self._add_indexes(ctx, manifest, poetry.get("source"))

        uv = _table(data, "tool", "uv")
        self._declare_strings(ctx, manifest, uv.get("dev-dependencies"))
        self._add_indexes(ctx, manifest, uv.get("index"))
        strategy = str(uv.get("index-strategy") or "")
        if strategy.startswith("unsafe"):
            ctx.indexes.append(PackageIndex(strategy, "unsafe-strategy", manifest))
        for name, spec in _table(uv, "sources").items():
            if isinstance(spec, dict) and (spec.get("git") or spec.get("url")):
                url = f"git+{spec['git']}" if spec.get("git") else str(spec["url"])
                if spec.get("rev"):
                    url += f"@{spec['rev']}"
                self._declare(ctx, manifest, str(name), url=url)
        for group in _table(data, "tool", "pdm", "dev-dependencies").values():
            self._declare_strings(ctx, manifest, group)

    def _queue_build_code(self, path: Path, data: dict[str, Any], ctx: ScanContext) -> None:
        """Code inside the project that a build runs, the way setup.py is run:
        a backend named with `backend-path`, and the hook files of Hatch, Poetry
        and PDM."""
        system = _table(data, "build-system")
        backend = str(system.get("build-backend") or "")
        named: list[tuple[str, str]] = []
        folders = system.get("backend-path")
        module = backend.partition(":")[0].replace(".", "/")
        if isinstance(folders, list) and module:
            for folder in folders[:_MAX_INCLUDES]:
                if isinstance(folder, str):
                    named += [(f"{folder}/{module}.py", "build backend"), (f"{folder}/{module}", "build backend")]
        hatch = _table(data, "tool", "hatch", "build")
        for table in (hatch, *_table(hatch, "targets").values()):
            custom = _table(table, "hooks").get("custom")
            if isinstance(custom, dict):
                named.append((str(custom.get("path") or "hatch_build.py"), "Hatch build hook"))
        poetry = _table(data, "tool", "poetry").get("build")
        script = poetry.get("script") if isinstance(poetry, dict) else poetry
        if isinstance(script, str):
            named.append((script, "Poetry build script"))
        pdm = _table(data, "tool", "pdm", "build")
        if backend.startswith("pdm.") or pdm:
            named.append((str(pdm.get("custom-hook") or "pdm_build.py"), "PDM build hook"))
            setup = pdm.get("run-setup-script") or pdm.get("setup-script")
            if isinstance(setup, str):
                named.append((setup, "PDM build script"))
        for name, origin in dict.fromkeys(named):
            target = resolve_within_root(path.parent / name, ctx)
            if target is None:
                ctx.gaps.append(f"{rel(path, ctx)}: {origin} '{name}' is outside the project and was not read")
            elif is_file(target):
                self._build_code.append((target, origin, path))
            elif is_file(target / "__init__.py"):
                self._build_code += [(f, origin, path) for f in sorted(target.glob("*.py"))[:_MAX_INCLUDES]]

    def _parse_tool_tables(self, ctx: ScanContext, manifest: str, tables: Sequence[object]) -> None:
        """Poetry and Pipfile tables: name = "spec" or name = {version, git}."""
        for table in tables:
            if not isinstance(table, dict):
                continue
            for name, spec in sorted(table.items()):
                if name.lower() == "python":
                    continue
                if isinstance(spec, dict):
                    url = str(spec.get("url") or "")
                    if spec.get("git"):
                        url = f"git+{spec['git']}" + (f"@{spec['rev']}" if spec.get("rev") else "")
                    if spec.get("path"):
                        url = "file:"
                    self._declare(ctx, manifest, name, str(spec.get("version", "")), url)
                else:
                    self._declare(ctx, manifest, name, spec if isinstance(spec, str) else "")

    def _add_indexes(self, ctx: ScanContext, manifest: str, sources: object) -> None:
        """[[source]] / [[index]] tables. The first replaces PyPI unless marked
        otherwise; explicit ones serve only the packages pinned to them."""
        for position, source in enumerate(sources if isinstance(sources, list) else []):
            if not isinstance(source, dict) or not source.get("url"):
                continue
            pinned = source.get("explicit") is True or source.get("priority") == "explicit"
            kind = "index" if pinned or position == 0 else "extra-index"
            ctx.indexes.append(PackageIndex(str(source["url"]), kind, manifest))

    def _parse_setup_cfg(self, path: Path, ctx: ScanContext) -> None:
        text = read_text_capped(path, ctx)
        if text is None:
            return
        parser = configparser.ConfigParser(interpolation=None, strict=False)
        try:
            parser.read_string(text)
        except configparser.Error as exc:
            ctx.findings.append(malformed_finding(ctx, path, str(exc).splitlines()[0]))
            return
        blocks = [parser.get("options", key, fallback="") for key in ("install_requires", "setup_requires")]
        if parser.has_section("options.extras_require"):
            blocks += [value for _, value in parser.items("options.extras_require")]
        for block in blocks:
            self._declare_strings(ctx, rel(path, ctx), re.split(r"[\n]+", block))

    # -- lockfiles ----------------------------------------------------------

    def _load_toml(self, path: Path, ctx: ScanContext) -> dict[str, Any] | None:
        text = read_text_capped(path, ctx)
        if text is None:
            return None
        try:
            return tomllib.loads(text)
        except (tomllib.TOMLDecodeError, RecursionError) as exc:
            ctx.findings.append(malformed_finding(ctx, path, str(exc)))
            return None

    def parse_lockfile(self, path: Path, ctx: ScanContext) -> None:
        if path.name == "Pipfile.lock":
            self._parse_pipfile_lock(path, ctx)
            return
        text = read_text_capped(path, ctx)
        data = self._load_toml(path, ctx) if text is not None else None
        if text is None or data is None:
            return
        lock = rel(path, ctx)
        lines = first_lines(text, _TOML_NAME_RE)
        # poetry/uv/pdm use [[package]], PEP 751 pylock uses [[packages]].
        packages = data.get("package", data.get("packages", []))
        for pkg in packages if isinstance(packages, list) else []:
            if not isinstance(pkg, dict) or "name" not in pkg:
                continue
            locator = _locator(pkg)
            if locator is None:
                ctx.unlocked.add((lock.rpartition("/")[0], normalize_name(str(pkg["name"]), "pypi")))
                continue  # the project itself, or a local path
            name = str(pkg["name"])
            url, source = locator
            ctx.locked.append(
                replace(
                    _locked(
                        name, str(pkg.get("version", "")), lock, lines.get(name, 0), url, source, _hash(pkg)
                    ),
                    files=_files(pkg),
                )
            )

    def _parse_pipfile_lock(self, path: Path, ctx: ScanContext) -> None:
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
        lock = rel(path, ctx)
        sources = data.get("_meta", {}).get("sources", []) if isinstance(data.get("_meta"), dict) else []
        self._add_indexes(ctx, lock, sources)
        urls = {
            str(s.get("name")): str(s.get("url", ""))
            for s in (sources if isinstance(sources, list) else [])
            if isinstance(s, dict)
        }
        for section in ("default", "develop"):
            for name, meta in sorted(_table(data, section).items()):
                if not isinstance(meta, dict) or meta.get("path"):
                    continue
                hashes = meta.get("hashes")
                digest = str(hashes[0]) if isinstance(hashes, list) and hashes else ""
                url = f"git+{meta['git']}" if meta.get("git") else urls.get(str(meta.get("index")), "")
                source = "git" if meta.get("git") else ""
                version = str(meta.get("version", "")).lstrip("=")
                ctx.locked.append(_locked(name, version, lock, 0, url, source, digest))

    # -- install scripts (setup.py static analysis) --------------------------

    def iter_install_scripts(self, ctx: ScanContext) -> None:
        for path in self._setup_py_paths:
            self._analyze_setup_py(path, ctx)
        self._setup_py_paths.clear()
        for path, origin, project in self._build_code:
            self._add_build_code(path, origin, project, ctx)
        self._build_code.clear()

    def _add_build_code(self, path: Path, origin: str, project: Path, ctx: ScanContext) -> None:
        source = read_text_capped(path, ctx)
        if source is None:
            return
        manifest = rel(project, ctx)
        ref = PackageRef(f"<build:{manifest}>", f"<build:{manifest.lower()}>", "pypi", declared_in=manifest)
        ctx.install_scripts.append(
            InstallScript(
                ecosystem="pypi",
                package=ref,
                file_path=rel(path, ctx),
                source=source[:MAX_SCRIPT_BYTES],
                language="python",
                origin=origin,
                full_size=len(source),
            )
        )
        for folder, target in python_imports(source, path):
            ctx.install_scripts.extend(
                follow(f"python {target}", folder, ref, origin, rel(path, ctx), ctx, report_missing=False)
            )

    def _analyze_setup_py(self, path: Path, ctx: ScanContext) -> None:
        source = read_text_capped(path, ctx)
        if source is None:
            return
        # `app/setup.py` inside a package is an ordinary module, not an installer.
        if (path.parent / "__init__.py").is_file() and not re.search(r"\b(setuptools|distutils|skbuild|torch\.utils)\b", source):
            return
        file_rel = rel(path, ctx)
        folder = path.parent.name if path.parent != Path(ctx.root) else Path(ctx.root).resolve().name
        pkg = PackageRef(
            name=f"<setup.py:{folder}>",
            normalized=f"<setup-py:{normalize_name(folder, 'pypi')}>",
            ecosystem="pypi",
            declared_in=file_rel,
        )
        # The whole setup.py body runs at install time: hand it to the
        # behavior rules as an install script.
        ctx.install_scripts.append(
            InstallScript(
                ecosystem="pypi",
                package=pkg,
                file_path=file_rel,
                source=source[:MAX_SCRIPT_BYTES],
                language="python",
                origin="setup.py",
                full_size=len(source),
            )
        )
        for module_dir, target in python_imports(source, path):
            ctx.install_scripts.extend(
                follow(f"python {target}", module_dir, pkg, "setup.py", file_rel, ctx, report_missing=False)
            )
        for folder_path in (path.parent, path.parent / "src"):
            for module in sorted(folder_path.glob("*/__init__.py"))[:_MAX_INCLUDES]:
                if not module.parent.name.startswith(("test", "doc", "example")):
                    self._add_startup_code(module, "import", "runs on import", ctx)
        # AST pass: custom cmdclass / install-command overrides. An AST match
        # is structural, so it carries higher confidence than any regex.
        try:
            with warnings.catch_warnings():
                warnings.simplefilter("ignore")  # about the scanned code, not for our user
                tree = ast.parse(source)
        except (SyntaxError, ValueError, RecursionError, MemoryError) as exc:
            detail = getattr(exc, "msg", None) or exc.__class__.__name__
            ctx.findings.append(malformed_finding(ctx, path, f"setup.py syntax error: {detail}"))
            return
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            func_name = getattr(node.func, "id", "") or getattr(node.func, "attr", "")
            if func_name != "setup":
                continue
            for kw in node.keywords:
                if kw.arg == "cmdclass":
                    ctx.findings.append(_cmdclass_finding(pkg, file_rel, source, kw.value))
                elif kw.arg in ("install_requires", "setup_requires"):
                    if isinstance(kw.value, ast.List | ast.Tuple):
                        deps = [
                            e.value
                            for e in kw.value.elts
                            if isinstance(e, ast.Constant) and isinstance(e.value, str)
                        ]
                        self._declare_strings(ctx, file_rel, deps)

    # -- installed environments ----------------------------------------------

    def scan_installed(self, dirs: Sequence[Path], ctx: ScanContext) -> None:
        """In site-packages, look at what runs without being asked: `import`
        lines in .pth files (executed at every Python start) and top-level
        package __init__ modules (executed on import)."""
        for site in sorted({s for d in dirs for s in _site_packages(d)}):
            try:
                entries = sorted(os.scandir(site), key=lambda e: e.name)
            except OSError:
                continue
            for entry in entries:
                path = Path(entry.path)
                if is_link(entry):
                    continue
                if entry.name.endswith(".dist-info"):
                    name, _, version = entry.name.removesuffix(".dist-info").partition("-")
                    ctx.installed.append(
                        PackageRef(name, normalize_name(name, "pypi"), "pypi", version, rel(path, ctx))
                    )
                elif entry.name.endswith(".pth"):
                    self._add_startup_code(path, "startup", "runs at every Python start", ctx)
                elif entry.is_dir() and (path / "__init__.py").is_file():
                    self._add_startup_code(path / "__init__.py", "import", "runs on import", ctx)
                elif entry.name in ("sitecustomize.py", "usercustomize.py"):
                    self._add_startup_code(path, "startup", "runs at every Python start", ctx)

    def _add_startup_code(self, path: Path, trigger: str, origin: str, ctx: ScanContext) -> None:
        source = read_text_capped(path, ctx)
        if not source:
            return
        if path.suffix == ".pth":
            lines = [ln for ln in source.splitlines() if ln.startswith(("import ", "import\t"))]
            source = "\n".join(lines)
            if not source:
                return
        owner = path.parent.name if path.name == "__init__.py" else path.name
        ctx.install_scripts.append(
            InstallScript(
                ecosystem="pypi",
                package=PackageRef(owner, normalize_name(owner, "pypi"), "pypi", declared_in=rel(path, ctx)),
                file_path=rel(path, ctx),
                source=source[:MAX_SCRIPT_BYTES],
                language="python",
                origin=origin,
                trigger=trigger,
            )
        )


# -- helpers -----------------------------------------------------------------


def _table(data: object, *keys: str) -> dict[str, Any]:
    """Nested lookup that tolerates any wrong type along the way."""
    for key in keys:
        data = data.get(key) if isinstance(data, dict) else None
    return data if isinstance(data, dict) else {}


def _locked(
    name: str, version: str, lock: str, line: int, url: str, source: str, integrity: str
) -> LockedPackage:
    return LockedPackage(
        ref=PackageRef(
            name=name,
            normalized=normalize_name(name, "pypi"),
            ecosystem="pypi",
            version=version,
            declared_in=lock,
            resolved_from=url,
            source=source,
        ),
        integrity=integrity,
        registry_url=url,
        lockfile_path=lock,
        line=line,
        depth=1,
    )


def _locator(pkg: dict[str, Any]) -> tuple[str, str] | None:
    """(url, source) of a locked package, or None if it is local."""
    source = _table(pkg, "source")
    if any(k in source for k in ("editable", "virtual", "directory", "path")):
        return None  # uv
    if source.get("git") or source.get("type") == "git" or pkg.get("git"):
        return f"git+{source.get('git') or source.get('url') or pkg.get('git')}", "git"
    if source.get("type") in ("directory", "file"):
        return None  # poetry
    vcs = _table(pkg, "vcs")
    if vcs:
        return f"{vcs.get('type', 'git')}+{vcs.get('url', '')}", "git"
    url = str(source.get("registry") or source.get("url") or pkg.get("index") or "")
    direct = source.get("type") == "url" or bool(source.get("url") and "type" not in source)
    return url, "url" if direct else ""


def _files(pkg: dict[str, Any]) -> tuple[LockedFile, ...]:
    """Every wheel and source archive the entry lists, with its address."""
    artifacts = [pkg.get("sdist")]
    for key in ("files", "wheels"):
        listed = pkg.get(key)
        artifacts += listed if isinstance(listed, list) else []
    found = []
    for artifact in artifacts:
        if not isinstance(artifact, dict):
            continue
        url = str(artifact.get("url") or "")
        name = str(artifact.get("file") or artifact.get("name") or artifact.get("filename") or "")
        name = unquote(url.partition("#")[0].partition("?")[0].rpartition("/")[2]) if url else name
        if name:
            hashed = bool(artifact.get("hash") or artifact.get("hashes") or "#sha256=" in url)
            found.append(LockedFile(name, url, hashed))
    return tuple(found)


def _hash(pkg: dict[str, Any]) -> str:
    """The first artifact hash, whatever the lockfile calls it."""
    artifacts = [pkg.get("sdist")]
    for key in ("files", "wheels"):
        listed = pkg.get(key)
        artifacts += listed if isinstance(listed, list) else []
    for artifact in artifacts:
        if isinstance(artifact, dict):
            if artifact.get("hash"):
                return str(artifact["hash"])
            hashes = artifact.get("hashes")
            if isinstance(hashes, dict) and hashes:
                algorithm, digest = next(iter(sorted(hashes.items())))
                return f"{algorithm}:{digest}"
    return ""


def _cmdclass_finding(pkg: PackageRef, file_rel: str, source: str, value: ast.expr) -> Finding:
    segment = ast.get_source_segment(source, value) or "cmdclass=..."
    return Finding(
        rule_id="R3-CMD",
        package=pkg,
        evidence=Evidence(file_path=file_rel, line=value.lineno, snippet=segment[:200]),
        confidence=Confidence.HIGH,
        severity=Severity.MEDIUM,
        message=(
            "setup.py overrides install commands via cmdclass; custom code will run at install time"
        ),
        remediation=(
            "Read the custom command classes before installing; prefer wheels "
            "(which skip setup.py execution) where possible."
        ),
        content_hash=content_digest(source),
    )


def _site_packages(folder: Path) -> Iterator[Path]:
    """site-packages directories belonging to one environment folder."""
    if folder.name == "site-packages":
        yield folder
    elif folder.name == "node_modules":
        return
    else:
        for pattern in ("Lib/site-packages", "lib/python*/site-packages", "*/lib"):
            for match in folder.glob(pattern):
                if match.is_dir() and not match.is_symlink():
                    yield match.resolve() if os.name == "nt" else match
