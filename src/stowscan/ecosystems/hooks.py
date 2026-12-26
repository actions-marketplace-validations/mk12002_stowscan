"""Follow an install-time command to the code it runs.

A hook rarely contains its payload. It says `node setup.mjs`, and setup.mjs
loads something else. This module turns a command line into the list of files
it would execute, then follows relative imports between them. It only reads:
nothing is ever run.

SECURITY: commands and import paths come from untrusted files, so every path
is confined to the scan root before it is opened, and the number of files and
the depth are bounded.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from itertools import islice
from pathlib import Path

from stowscan.core.models import InstallScript, PackageRef, ScanContext
from stowscan.ecosystems.base import (
    MAX_SCRIPT_BYTES,
    is_file,
    read_text_capped,
    rel,
    resolve_within_root,
)

_MAX_FILES = 60
_MAX_DEPTH = 4
_MAX_QUEUE = 400

_SCRIPT_PATH_RE = re.compile(r"(?:\.(?:js|cjs|mjs|ts|sh|py)|/[^./]{1,80})$|^[^./]{1,80}$")
_RUNNERS = {
    "node", "nodejs", "bun", "deno", "tsx", "ts-node",
    "sh", "bash", "zsh", "dash",
    "python", "python3", "py",
    "pwsh", "powershell",
}  # fmt: skip
_INLINE_FLAGS = {"-e", "--eval", "-p", "--print", "-c", "-command", "eval"}
_LANGUAGES = {
    ".js": "js", ".cjs": "js", ".mjs": "js", ".ts": "js", ".mts": "js", ".cts": "js",
    ".sh": "shell", ".bash": "shell", ".zsh": "shell", ".ps1": "shell",
    ".bat": "shell", ".cmd": "shell",
    ".py": "python",
}  # fmt: skip
_RUNNER_LANGUAGE = {
    "sh": "shell", "bash": "shell", "zsh": "shell", "dash": "shell",
    "pwsh": "shell", "powershell": "shell",
    "python": "python", "python3": "python", "py": "python",
}  # fmt: skip
_JS_SUFFIXES = ("", ".js", ".cjs", ".mjs", ".ts", "/index.js")
_SCRIPT_NAME_RE = re.compile(r"[\w-]{1,60}\.(?:js|cjs|mjs|sh|py)")
_NPM_RUN_RE = re.compile(r"\b(?:npm|pnpm|yarn|bun)\s+(?:(?:run|run-script)\s+)?([\w:.-]+)")
_SPLIT_RE = re.compile(r"[\s;&|()<>]+")
_JS_IMPORT_RE = re.compile(
    r"""(?:\brequire\s*\(|\bimport\s*\(|\bfrom|\bimport)\s*['"](\.{1,2}(?:/[^'"\n]{0,200})?)['"]"""
)
# path.join(__dirname, "..", "main.js"): how a script names a file it will launch.
_JS_JOINED_RE = re.compile(r"""\b(?:join|resolve)\s*\(\s*__dirname\s*((?:,\s*['"][^'"\n]{1,80}['"]\s*){1,6})\)""")
_JS_STRING_RE = re.compile(r"""['"]([^'"\n]{1,80})['"]""")
# gyp runs the command in <!(...) and <!@(...) while it reads the file.
_GYP_COMMAND_RE = re.compile(r"<!@?\(([^()\n]{1,400})")


# The file handed to fork("./x.js"), spawn("node", ["x.js"]), exec("node x.js").
_JS_SPAWN_RE = re.compile(r"\b(?:fork|spawn|spawnSync|exec|execSync|execFile|execFileSync)\s*\(([^()\n]{1,300})")
_PY_SPAWN_RE = re.compile(r"\b(?:system|popen|Popen|run|call|check_call|check_output)\s*\(([^()\n]{1,300})")
_FILE_RE = re.compile(r"(?<![\w./-])(\.{0,2}/?[\w-][\w./-]{0,150}\.(?:js|cjs|mjs|ts|sh|ps1|py|bat|cmd))\b")
_PY_IMPORT_RE = re.compile(r"^[ \t]*(?:from[ \t]+(\.?[A-Za-z_]\w*)[ \t]+import|import[ \t]+([A-Za-z_]\w*))", re.M)


def python_imports(source: str, path: Path) -> list[tuple[Path, str]]:
    """Single-file modules beside a script that it imports. Packages are left
    out: that is the project's own library, and nearly all setup files read a
    version number from it."""
    names = dict.fromkeys((a or b).lstrip(".") for a, b in _PY_IMPORT_RE.findall(source))
    return [(path.parent, f"{name}.py") for name in names if is_file(path.parent / f"{name}.py")]


def gyp_commands(source: str) -> list[str]:
    return [m.group(1) for m in islice(_GYP_COMMAND_RE.finditer(source), _MAX_FILES)]


def _joined(source: str) -> list[str]:
    """Paths built from __dirname, in a script that also starts processes."""
    if "spawn" not in source and "exec" not in source and "fork" not in source:
        return []
    calls = islice(_JS_JOINED_RE.finditer(source), _MAX_FILES)
    return ["/".join(_JS_STRING_RE.findall(call.group(1))) for call in calls]


def _spawned(source: str, language: str) -> list[str]:
    pattern = _PY_SPAWN_RE if language == "python" else _JS_SPAWN_RE
    calls = islice(pattern.finditer(source), _MAX_FILES)
    return [m.group(1) for call in calls for m in _FILE_RE.finditer(call.group(1))]


def expand_npm_run(command: str, scripts: Mapping[str, object]) -> list[str]:
    """`npm run build` runs another script; return every command involved."""
    seen: set[str] = set()
    commands = [command]
    for current in commands:  # grows while we iterate, bounded below
        for m in _NPM_RUN_RE.finditer(current):
            name = m.group(1)
            if name in ("i", "ci", "install"):
                continue  # installs packages; the project's own hooks are read anyway
            target = scripts.get(name)
            if name not in seen and isinstance(target, str) and len(commands) < _MAX_FILES:
                seen.add(name)
                commands.append(target)
    return commands


def _invoked_files(command: str) -> list[tuple[str, str]]:
    """(path, default language) for each file a command line would execute."""
    out: list[tuple[str, str]] = []
    tokens = [t.strip("\"'`") for t in _SPLIT_RE.split(command)]
    i = 0
    command_start = next((n for n, t in enumerate(tokens) if t), 0)
    while i < len(tokens):
        token = tokens[i].replace("\\", "/")
        runner = token.rsplit("/", 1)[-1].removesuffix(".exe").lower()
        i += 1
        if runner in _RUNNERS:
            inline = False
            while i < len(tokens) and (tokens[i].startswith("-") or tokens[i] in ("run", "eval")):
                inline = inline or tokens[i].lower() in _INLINE_FLAGS
                i += 1
            if not inline and i < len(tokens) and tokens[i]:
                out.append((tokens[i].replace("\\", "/"), _RUNNER_LANGUAGE.get(runner, "js")))
                i += 1
        elif token.startswith(("./", "../")):
            out.append((token, "shell"))
        elif i == 1 + command_start and _SCRIPT_NAME_RE.fullmatch(token):
            out.append((token, _LANGUAGES.get("." + token.rsplit(".", 1)[-1], "shell")))
    # "$" is a shell variable and "~" the home folder: neither is in the project.
    return [(p, lang) for p, lang in out if "$" not in p and "://" not in p and not p.startswith("~")]


def _resolve(base: Path, target: str, ctx: ScanContext) -> tuple[Path | None, bool]:
    """(file inside the root or None, whether the path tried to leave it)."""
    escaped = False
    for suffix in _JS_SUFFIXES:
        path = resolve_within_root(base / (target + suffix), ctx)
        if path is None:
            escaped = True
            continue
        try:
            if is_file(path):
                return path, False
        except OSError:
            continue
    return None, escaped


def follow(
    command: str,
    base: Path,
    package: PackageRef,
    origin: str,
    source_file: str,
    ctx: ScanContext,
    trigger: str = "install",
    report_missing: bool = True,
) -> list[InstallScript]:
    """Every file `command` would run from `base`, and what those import."""
    found: list[InstallScript] = []
    seen: set[Path] = set()
    named: dict[str, str] = {}
    for target, language in _invoked_files(command):
        named.setdefault(target, language)
    if len(named) > _MAX_QUEUE:
        ctx.gaps.append(f"{source_file}: {origin} names over {_MAX_QUEUE} files; the rest was not read")
    first = list(named.items())[:_MAX_QUEUE]
    queue = [(base, target, language, 0, False) for target, language in first]
    tried: set[tuple[Path, str]] = set()
    for folder, target, default, depth, imported in queue:  # grows while we iterate, bounded below
        if len(found) >= _MAX_FILES:
            ctx.gaps.append(f"{source_file}: {origin} runs over {_MAX_FILES} files; the rest was not read")
            break
        if (folder, target) in tried:
            continue
        tried.add((folder, target))
        path, escaped = _resolve(folder, target, ctx)
        if path is None:
            if escaped and depth == 0:
                ctx.warnings.append(
                    f"{source_file}: {origin} references '{target}' outside the "
                    "project — not followed"
                )
            elif report_missing and depth == 0 and ("/" in target or "." in target):
                ctx.gaps.append(f"{source_file}: {origin} runs '{target}', which is not in the project")
            continue
        if path in seen:
            continue
        seen.add(path)
        source = read_text_capped(path, ctx)
        if source is None:
            continue
        language = _LANGUAGES.get(path.suffix.lower(), default)
        found.append(
            InstallScript(
                ecosystem=ctx.ecosystem,
                package=package,
                file_path=rel(path, ctx),
                source=source[:MAX_SCRIPT_BYTES],
                language=language,
                origin=f"{origin} -> {target}",
                trigger=trigger,
                full_size=len(source),
                imported=imported,
            )
        )
        if depth < _MAX_DEPTH:
            code = source[:MAX_SCRIPT_BYTES]
            nested: list[tuple[Path, str, str]] = []
            imports: list[tuple[Path, str, str]] = []
            if language == "shell":
                commands = "\n".join(ln for ln in code.splitlines() if not ln.lstrip().startswith("#"))
                # A script runs from the package folder but may first change to its own.
                for file, kind in islice(_invoked_files(commands), _MAX_FILES):
                    nested += [(base, file, kind), (path.parent, file, kind)]
            else:
                for file in _spawned(code, language):
                    nested += [(base, file, language), (path.parent, file, language)]
            if language == "js":
                imports += [(path.parent, m.group(1), "js") for m in _JS_IMPORT_RE.finditer(code)]
                nested += [(path.parent, name, "js") for name in _joined(code) if _SCRIPT_PATH_RE.search(name)]
            elif language == "python":
                imports += [(where, name, "python") for where, name in python_imports(code, path)]
            following = [(*item, depth + 1, imported) for item in nested]
            following += [(*item, depth + 1, True) for item in imports]
            queue.extend(following[: max(0, _MAX_QUEUE - len(queue))])
    return found
