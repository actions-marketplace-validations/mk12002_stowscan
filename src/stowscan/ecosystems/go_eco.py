"""Go ecosystem parser: go.mod (requires) and go.sum (hash entries).

Go has no arbitrary install hooks (`go get` does not execute module code), so
behavioral rules are largely N/A here — an honest scope statement, not a gap.
The rules that do apply: typosquatting on module paths, dependency confusion,
and go.sum integrity/drift.
"""

from __future__ import annotations

import re
from pathlib import Path

from stowscan.core.corpus import normalize_name
from stowscan.core.models import LockedPackage, PackageRef, ScanContext
from stowscan.ecosystems.base import Ecosystem, malformed_finding, read_text_capped, rel

_REQUIRE_LINE_RE = re.compile(
    r"^\s*(?P<path>[A-Za-z0-9][\w.\-/~]*(?:\.[a-z]{2,})[\w.\-/]*)\s+(?P<version>v[\w.\-+]+)"
)
_GOSUM_LINE_RE = re.compile(
    r"^(?P<path>\S+)\s+(?P<version>v\S+)\s+(?P<hash>h1:[A-Za-z0-9+/=]+)$"
)


def _ref(path: str, version: str, manifest: str, alias: str = "") -> PackageRef:
    return PackageRef(
        name=path,
        normalized=normalize_name(path, "go"),
        ecosystem="go",
        version=version,
        declared_in=manifest,
        alias=alias if alias != path else "",
    )


class GoEcosystem(Ecosystem):
    name = "go"
    manifest_names = ("go.mod",)

    def discover(self, root: Path, files: list[Path]) -> list[Path]:
        return [f for f in files if f.name == "go.mod"]

    def discover_lockfiles(self, root: Path, files: list[Path]) -> list[Path]:
        return [f for f in files if f.name == "go.sum"]

    def parse_manifest(self, path: Path, ctx: ScanContext) -> None:
        text = read_text_capped(path, ctx)
        if text is None:
            return
        manifest_rel = rel(path, ctx)
        block = ""  # the parenthesized directive we are inside, if any
        saw_module_or_require = False
        required: list[PackageRef] = []
        replaced: dict[str, tuple[str, str]] = {}
        for raw in text.splitlines():
            line = raw.split("//", 1)[0].strip()
            if not line:
                continue
            if block and line == ")":
                block = ""
                continue
            directive, _, rest = line.partition(" ")
            if block:
                directive, rest = block, line
            elif rest.strip() == "(":
                block = directive
                saw_module_or_require = saw_module_or_require or directive == "require"
                continue
            if directive in ("module", "go", "toolchain", "require"):
                saw_module_or_require = True
            if directive == "require":
                m = _REQUIRE_LINE_RE.match(rest)
                if m:
                    required.append(_ref(m.group("path"), m.group("version"), manifest_rel))
            elif directive == "replace":
                old, arrow, new = rest.partition("=>")
                if arrow and old.split() and new.split():
                    target = new.split()
                    replaced[old.split()[0]] = (target[0], target[1] if len(target) > 1 else "")

        for ref in required:
            if ref.name not in replaced:
                ctx.declared.append(ref)
                continue
            # The build uses the replacement, so that is what gets judged. A
            # filesystem path has no version and is part of this project.
            name, version = replaced[ref.name]
            if version:
                ctx.declared.append(_ref(name, version, manifest_rel, alias=ref.name))
        # An empty go.mod is how Go projects keep a folder out of the main module.
        if not saw_module_or_require and any(ln.split("//")[0].strip() for ln in text.splitlines()):
            ctx.findings.append(
                malformed_finding(ctx, path, "no module/require directives found")
            )

    def parse_lockfile(self, path: Path, ctx: ScanContext) -> None:
        text = read_text_capped(path, ctx)
        if text is None:
            return
        lock_rel = rel(path, ctx)
        for line_no, raw in enumerate(text.splitlines(), start=1):
            line = raw.strip()
            if not line:
                continue
            m = _GOSUM_LINE_RE.match(line)
            if not m:
                ctx.findings.append(
                    malformed_finding(
                        ctx, path, f"malformed go.sum line {line_no}: {line[:80]!r}", partly=True
                    )
                )
                continue
            mod_path = m.group("path")
            version = m.group("version").removesuffix("/go.mod")
            ctx.locked.append(
                LockedPackage(
                    ref=PackageRef(
                        name=mod_path,
                        normalized=normalize_name(mod_path, "go"),
                        ecosystem="go",
                        version=version,
                        declared_in=lock_rel,
                    ),
                    integrity=m.group("hash"),
                    lockfile_path=lock_rel,
                    line=line_no,
                    depth=1,
                )
            )

    def iter_install_scripts(self, ctx: ScanContext) -> None:
        # Documented N/A: `go get`/`go build` of a dependency does not run
        # arbitrary module install hooks. (cgo and go:generate run at *build*
        # time in the consumer's own invocation and are out of scan scope.)
        return
