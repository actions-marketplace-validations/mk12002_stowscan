"""What the code of a package can do: which hosts it contacts, whether it starts
programs, reads secrets, or runs by itself at install.

`stowscan scan` judges only code that runs by itself, because every web library
opens connections. `stowscan compare` asks a different question, what a release
can do that the one before could not, so here all code of the package counts.

Files are read as text and never run. The patterns for install-time behavior in
`rules.behavior` are reused where they fit.
"""

from __future__ import annotations

import ast
import ipaddress
import json
import os
import re
import tomllib
import warnings
from bisect import bisect_right
from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath

from stowscan.core.engine import collect as collect_contexts
from stowscan.core.engine import discover
from stowscan.core.models import Confidence, PackageRef, Severity
from stowscan.rules import behavior

_LANGUAGES = {
    ".js": "js", ".cjs": "js", ".mjs": "js", ".jsx": "js", ".ts": "js", ".mts": "js", ".cts": "js",
    ".tsx": "js", ".py": "python", ".pyw": "python", ".pth": "python", ".rs": "rust",
    ".sh": "shell", ".bash": "shell", ".zsh": "shell", ".ps1": "shell", ".bat": "shell", ".cmd": "shell",
}  # fmt: skip
_ASIDE = {"test", "tests", "__tests__", "spec", "docs", "doc", "example", "examples", "benchmark", "benchmarks", "demo", "fixtures"}
_SKIPPED_FOLDERS = {".git", "node_modules"}
_MAX_FILES = 20_000
_MAX_CODE = 5 * 1024 * 1024
_MAX_TOTAL = 150 * 1024 * 1024
_MAX_TEXT = 1024 * 1024
_MAX_MATCHES = 5_000  # per pattern and file

LOW, MEDIUM, HIGH = Severity.LOW, Severity.MEDIUM, Severity.HIGH


@dataclass(frozen=True)
class Ability:
    rule: str  # "U-NET"; see compare.CATALOG
    what: str  # what tells two abilities of one kind apart, such as the host
    severity: Severity
    confidence: Confidence
    file: str
    line: int
    snippet: str


@dataclass
class Profile:
    """Everything one package can do."""

    package: PackageRef
    abilities: dict[tuple[str, str], Ability] = field(default_factory=dict)
    domains: set[str] = field(default_factory=set)  # named anywhere, the README included
    dependencies: dict[str, str] = field(default_factory=dict)
    files: dict[str, int] = field(default_factory=dict)
    gaps: list[str] = field(default_factory=list)

    def add(self, ability: Ability) -> None:
        key = (ability.rule, ability.what)
        known = self.abilities.get(key)
        if known is None or ability.severity > known.severity:
            self.abilities[key] = ability


# -- patterns -----------------------------------------------------------------

_NETWORK = {
    "js": re.compile(
        r"""(?:require\s*\(\s*|\bfrom\s*|\bimport\s*\(?\s*)['"](?:node:)?(?:https?|http2|net|tls|dns|dgram|axios|got|undici|node-fetch|request|superagent|needle|ws|nodemailer)(?:/promises)?['"]|(?<![.\w])fetch\s*\(|\bglobalThis\.fetch\s*\(|new\s+(?:XMLHttpRequest|WebSocket)\b|\bsendBeacon\s*\("""
    ),
    "python": re.compile(
        r"^[ \t]*(?:from|import)[ \t]+(?:requests|httpx|aiohttp|urllib3|urllib\.request|http\.client|socket|smtplib|ftplib|websockets?|pycurl)\b|\burllib\.request\.",
        re.M,
    ),
    "rust": re.compile(r"\b(?:TcpStream|UdpSocket)::(?:connect|bind)|\b(?:reqwest|ureq|hyper)::|\bstd::net::"),
    "shell": re.compile(r"\b(?:curl|wget|Invoke-WebRequest|Invoke-RestMethod|iwr|irm)\b\s+\S"),
}
_PROGRAMS = {
    "js": re.compile(
        r"""['"](?:node:)?child_process['"]|\bBun\.(?:spawn|\$)|\bDeno\.(?:Command|run)\b|(?:require\s*\(\s*|\bfrom\s*)['"](?:execa|cross-spawn|shelljs|zx)['"]"""
    ),
    "python": re.compile(
        r"^[ \t]*(?:from|import)[ \t]+(?:subprocess|pty)\b|\bos\.(?:system|popen|exec[lv]p?e?|spawn[lv]p?e?)\s*\(|\bcreate_subprocess_(?:exec|shell)\s*\(",
        re.M,
    ),
    "rust": re.compile(r"\bCommand::new\s*\("),
}
_CODE = {
    "js": re.compile(r"(?<![.\w$])eval\s*\(|\bnew\s+Function\s*\(|\brunIn(?:New|This)?Context\s*\(|\.\s*_compile\s*\("),
    "python": re.compile(r"(?<![.\w])(?:exec|eval)\s*\((?!\s*\))|\bmarshal\.loads\s*\("),
}
_TOKENS = {
    "js": re.compile(
        r"""\bprocess\.env(?:\.|\[\s*['"])([A-Z0-9_]{0,60}(?:TOKEN|SECRET|PASSWORD|PASSWD|API_?KEY|PRIVATE_KEY|ACCESS_KEY|CREDENTIALS?)[A-Z0-9_]{0,60})\b"""
    ),
    "python": re.compile(
        r"""\b(?:environ(?:\.get\s*\(|\[)|getenv\s*\()\s*['"]([A-Z0-9_]{0,60}(?:TOKEN|SECRET|PASSWORD|PASSWD|API_?KEY|PRIVATE_KEY|ACCESS_KEY|CREDENTIALS?)[A-Z0-9_]{0,60})['"]"""
    ),
}
_WALLET = re.compile(
    r"\bwindow\.(?:ethereum|solana|phantom|tronWeb)\b|\beth_sendTransaction\b|\bsignAllTransactions\b|\bMetaMask\b.{0,40}\b(?:vault|Extension)\b"
)
_URL_RE = re.compile(r"""\b(?:https?|wss?)://([^\s'"`<>()\\{}|^\[\]]{3,300})""")
_HOST_RE = re.compile(r"(?:[\w-]{1,63}\.){1,8}[a-zA-Z][\w-]{1,23}|\d{1,3}(?:\.\d{1,3}){3}")
_EMAIL_RE = re.compile(r"(?<![\w.+@/:-])([\w.+-]{1,64}@(?:[\w-]{1,63}\.){1,4}[a-zA-Z]{2,12})(?![\w@/.-])")
_RECIPIENT_RE = re.compile(r"""\b(?:b?cc|to|recipients?|send_?to|mail_?to|rcpt)\b['"]?\s{0,4}[:=(,\[]{1,3}[^;\n]{0,60}$""", re.I)

_SHARED_HOSTS = (
    "github.io", "gitlab.io", "vercel.app", "netlify.app", "workers.dev", "pages.dev", "herokuapp.com",
    "web.app", "firebaseapp.com", "onrender.com", "amazonaws.com", "cloudfront.net", "azurewebsites.net",
    "windows.net", "run.app", "appspot.com", "repl.co", "replit.app", "glitch.me", "fly.dev", "railway.app",
    "googleusercontent.com", "blogspot.com", "wordpress.com", "ngrok.io", "ngrok-free.app", "ngrok.app",
    "trycloudflare.com", "supabase.co", "firebaseio.com", "duckdns.org", "r2.dev",
)  # fmt: skip
_OWNER_HOSTS = {"github.com", "raw.githubusercontent.com", "gist.githubusercontent.com", "gist.github.com", "gitlab.com"}
_NOT_CONTACTED = re.compile(
    r"(?:^|\.)(?:example\.(?:com|org|net)|localhost|w3\.org|schema\.org|json-schema\.org|mozilla\.org|ietf\.org|"
    r"whatwg\.org|ecma-international\.org|wikipedia\.org|stackoverflow\.com|spdx\.org|apache\.org|opensource\.org|"
    r"python\.org|nodejs\.org|npmjs\.com|readthedocs\.io|example|invalid|test|local)$|^(?:127\.|0\.0\.0\.0|10\.|192\.168\.)"
)
_RESOLVERS = {"1.1.1.1", "1.0.0.1", "8.8.8.8", "8.8.4.4", "9.9.9.9", "208.67.222.222"}
_NATIVE_MAGIC = (b"MZ", b"\x7fELF", b"\xcf\xfa\xed\xfe", b"\xca\xfe\xba\xbe", b"\xfe\xed\xfa\xcf")
_NATIVE_SUFFIXES = {".node", ".exe", ".dll", ".so", ".dylib", ".pyd", ".bin", ""}

_REUSED = {  # rule in behavior -> (rule here, severity)
    "R3-B2": ("U-SECRET", MEDIUM),
    "R3-B3": ("U-SECRET", HIGH),
    "R3-B6": ("U-STAY", HIGH),
    "R3-B8": ("U-MACHINE", LOW),
    "R3-B9": ("U-DROP", HIGH),
}
_TAKEOVER = ("opens a remote shell", "attackers use to launch payloads", "straight into a shell", "executes it directly")
# A download, and next to it a program that is started: how a hijacked release brings its second stage.
_SAVES = re.compile(r"\burlretrieve\b|\bcurl\b|\bwget\b|\bcreateWriteStream\b|\bwriteFile(?:Sync)?\b|\.write\(|\bwrite_bytes\b|\bDownloadFile\b")
_STARTS = {
    "js": re.compile(r"\b(?:spawn|exec|execFile)(?:Sync)?\s*\("),
    "python": re.compile(r"\bsubprocess\.(?:Popen|run|call|check_call|check_output)\s*\(|\bos\.(?:system|popen|startfile|exec\w+)\s*\("),
}
_NEAR = 700
_DECODED_RUN = re.compile(
    r"""(?<![.\w$])(?:eval|Function)\s*\(\s*(?:atob|Buffer\.from|String\.fromCharCode|decodeURIComponent|unescape)\b|\[\s*['"]e['"]\s*\+\s*['"]v['"]"""
)
_ASIDE_RE = re.compile(r"(?<=[;}),])[ \t]{200,}(?=[\w(!])")
_PUBLISH = re.compile(r"""\bnpm['",\s\[]{1,6}publish\b|/-/whoami\b|\btwine['",\s\[]{1,6}upload\b|registry\.npmjs\.org/-/user""")
_HIDING = ("executes decoded", "web address in base64", "character codes")
_SECRET_NAMES = {
    "R3-B2": "every environment variable",
    "R3-B3": "places where credentials are stored",
}


def _reused() -> Iterator[tuple[behavior._Pattern, str, str, Severity]]:
    for pattern in behavior._PATTERNS:
        text = pattern.message
        if any(t in text for t in _TAKEOVER):
            yield pattern, "U-SHELL", re.sub(r"^(install-time )?code |^install-time \w+ ", "", text), HIGH
        elif pattern.rule_id == "R3-B4" and any(t in text for t in _HIDING):
            yield pattern, "U-HIDDEN", re.sub(r"^\S+ (code |JS )?", "", text), HIGH
        elif pattern.rule_id in _REUSED:
            rule, severity = _REUSED[pattern.rule_id]
            yield pattern, rule, "", severity


_REUSED_PATTERNS = tuple(_reused())


# -- hosts --------------------------------------------------------------------


def domain(host: str) -> str:
    """The part of a host name that one owner controls, roughly."""
    host = host.lower().rstrip(".")
    if re.fullmatch(r"[\d.]+", host):
        return host
    if any(host.endswith("." + shared) for shared in _SHARED_HOSTS):
        return host
    labels = host.split(".")
    keep = 3 if len(labels) > 2 and len(labels[-1]) == 2 and labels[-2] in ("co", "com", "org", "net", "gov", "ac") else 2
    return ".".join(labels[-keep:])


def _bare_ip(host: str) -> bool:
    """A public IP address, which no project uses for its own service."""
    try:
        return ipaddress.ip_address(host).is_global and host not in _RESOLVERS
    except ValueError:
        return False


def _address(rest: str) -> tuple[str, str]:
    """(what to show, what one owner controls) for the text after `https://`."""
    host, _, path = rest.partition("/")
    host = host.rpartition("@")[2].partition(":")[0].lower()
    if not _HOST_RE.fullmatch(host) or _NOT_CONTACTED.search(host):
        return "", ""
    if host in _OWNER_HOSTS:
        owner = path.partition("/")[0].lower()
        return (f"{host}/{owner}", f"{host}/{owner}") if owner else ("", "")
    return host, domain(host)


# -- reading one file ---------------------------------------------------------


def _docstrings(text: str) -> list[tuple[int, int]]:
    """Line ranges of docstrings, where addresses and examples are only prose."""
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            tree = ast.parse(text)
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return []
    found = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Expr) and isinstance(node.value, ast.Constant) and isinstance(node.value.value, str):
            found.append((node.lineno, node.end_lineno or node.lineno))
    return found


class _Source:
    """One file, with split strings put together and a way back to line numbers."""

    def __init__(self, text: str, language: str, path: str) -> None:
        self.original, self.language, self.path = text, language, path
        self.text, shifts = behavior._joined_strings(text) if language in ("js", "python") else (text, [])
        self._new = [new for new, _ in shifts]
        self._old = [old for _, old in shifts]
        self._breaks = [m.start() for m in re.finditer("\n", text)]
        self._prose = _docstrings(text) if language == "python" and '"""' in text or "'''" in text else []

    def place(self, index: int) -> tuple[int, int]:
        """(position in the file, line)"""
        at = bisect_right(self._new, index)
        old = self._old[at - 1] + index - self._new[at - 1] if at else index
        return old, bisect_right(self._breaks, old - 1) + 1

    def counts(self, index: int) -> bool:
        old, line = self.place(index)
        if any(first <= line <= last for first, last in self._prose):
            return False
        return not behavior._in_comment(self.original, old, self.language)

    def first(self, pattern: re.Pattern[str]) -> int | None:
        return next((i for i, _ in self.matches(pattern)), None)

    def matches(self, pattern: re.Pattern[str]) -> Iterator[tuple[int, re.Match[str]]]:
        for number, m in enumerate(pattern.finditer(self.text)):
            if number >= _MAX_MATCHES:
                return
            if self.counts(m.start()):
                yield m.start(), m


def _read_code(source: _Source, profile: Profile) -> None:
    aside = any(part.lower() in _ASIDE for part in source.path.split("/")[:-1])

    def add(rule: str, what: str, severity: Severity, index: int, confidence: Confidence = Confidence.MEDIUM) -> None:
        old, line = source.place(index)
        snippet = behavior._snippet(source.original, old)
        profile.add(Ability(rule, what, min(severity, LOW) if aside else severity, confidence, source.path, line, snippet))

    language = source.language
    network = source.first(_NETWORK[language]) if language in _NETWORK else None
    if network is not None:
        add("U-NET", "", MEDIUM, network)
    for rule, table in (("U-RUN", _PROGRAMS), ("U-CODE", _CODE)):
        if language in table and (at := source.first(table[language])) is not None:
            add(rule, "", MEDIUM, at)
    if language in _TOKENS:
        for at, m in source.matches(_TOKENS[language]):
            add("U-TOKEN", m.group(1), LOW, at)
    if language == "js" and (at := source.first(_WALLET)) is not None:
        add("U-WALLET", "", MEDIUM, at)
    for pattern, rule, what, severity in _REUSED_PATTERNS:
        if language not in pattern.languages:
            continue
        for at, m in source.matches(pattern.regex):
            name = what
            if rule == "U-DROP":
                name = m.group(0)[:60] if "service" in pattern.message else pattern.message.partition(",")[0]
            elif rule == "U-SECRET":
                name = _SECRET_NAMES[pattern.rule_id]
            add(rule, name, severity, at, Confidence.HIGH if severity == HIGH else Confidence.MEDIUM)
            break
    if language in ("js", "python", "shell") and (at := source.first(_PUBLISH)) is not None:
        add("U-PUBLISH", "", HIGH, at)
    if language in ("js", "python") and (at := source.first(_ASIDE_RE)) is not None:
        add("U-HIDDEN", "stands far to the right, behind hundreds of spaces", HIGH, at, Confidence.HIGH)
    if language == "js":
        if (at := source.first(_DECODED_RUN)) is not None:
            add("U-HIDDEN", "runs text that it decodes first", HIGH, at, Confidence.HIGH)
        names = [m.start() for _, m in zip(range(behavior._OBFUSCATOR_MIN), behavior._OBFUSCATOR_RE.finditer(source.text), strict=False)]
        if len(names) == behavior._OBFUSCATOR_MIN:
            add("U-HIDDEN", "was processed by an obfuscator", HIGH, names[0], Confidence.HIGH)
    if language in ("js", "python") and behavior._RUNS_TEXT_RE.search(source.text):
        packed = behavior._PACKED_RE.search(source.text)
        if packed and source.counts(packed.start()):
            add("U-HIDDEN", "carries a large encoded block and a call that executes text", HIGH, packed.start())

    for at, m in source.matches(_URL_RE):
        shown, owner = _address(m.group(1))
        if not shown:
            continue
        starts_text = at > 0 and source.text[at - 1] in "'\"`"
        contacts = network is not None and starts_text or language == "shell"
        severity = HIGH if starts_text and _bare_ip(owner) else MEDIUM if contacts else LOW
        add("U-HOST", f"{shown}\x1f{owner}", severity, at)
        if starts_text and language in _STARTS:
            around = source.text[max(0, at - _NEAR) : at + _NEAR]
            if _SAVES.search(around) and _STARTS[language].search(around):
                add("U-SHELL", f"downloads a file from {shown} and starts a program", HIGH, at)
    for at, m in source.matches(_EMAIL_RE):
        address = m.group(1).lower()
        sends = _RECIPIENT_RE.search(source.text[max(0, at - 100) : at])
        reserved = _NOT_CONTACTED.search(address.partition("@")[2]) and not (sends and address.endswith(".invalid"))
        if reserved or address.startswith(("git@", "noreply@")):
            continue
        add("U-MAIL", address, HIGH if sends else LOW, at)


# -- the package itself -------------------------------------------------------


def _manifest(folder: Path, name: str) -> tuple[str, Path] | None:
    found = sorted((p for p in folder.rglob(name) if p.is_file()), key=lambda p: (len(p.parts), str(p)))
    if not found:
        return None
    with found[0].open("rb") as f:
        return f.read(_MAX_TEXT * 8).decode("utf-8-sig", "replace"), found[0]


def _dict(value: object) -> dict:
    return value if isinstance(value, dict) else {}


def _npm(text: str) -> tuple[PackageRef, dict[str, str]]:
    try:
        data = _dict(json.loads(text))
    except (ValueError, RecursionError):
        data = {}
    needs = {
        str(name): str(spec)
        for kind in ("dependencies", "optionalDependencies", "peerDependencies")
        for name, spec in _dict(data.get(kind)).items()
    }
    return _ref(str(data.get("name") or ""), "npm", str(data.get("version") or "")), needs


def _ref(name: str, ecosystem: str, version: str) -> PackageRef:
    from stowscan.core.corpus import normalize_name

    name = name or "package"
    return PackageRef(name, normalize_name(name, ecosystem), ecosystem, version)


_REQUIRES_RE = re.compile(r"([A-Za-z0-9][\w.-]{0,200})\s*(?:\[[^\]]{0,200}\])?\s*(.{0,300})")


def _python(text: str) -> tuple[PackageRef, dict[str, str]]:
    fields: dict[str, str] = {}
    needs: dict[str, str] = {}
    for line in text.partition("\n\n")[0].splitlines():
        key, _, value = line.partition(": ")
        if key == "Requires-Dist" and "extra ==" not in value:
            if m := _REQUIRES_RE.match(value.strip()):
                needs[m.group(1).lower().replace("_", "-").replace(".", "-")] = m.group(2)
        else:
            fields.setdefault(key, value.strip())
    return _ref(fields.get("Name", ""), "pypi", fields.get("Version", "")), needs


def _cargo(text: str) -> tuple[PackageRef, dict[str, str]]:
    try:
        data = tomllib.loads(text)
    except (tomllib.TOMLDecodeError, RecursionError):
        data = {}
    needs: dict[str, str] = {}
    for kind in ("dependencies", "build-dependencies"):
        for name, spec in _dict(data.get(kind)).items():
            real = _dict(spec).get("package", name)
            needs[str(real)] = str(_dict(spec).get("git") or _dict(spec).get("version") or spec)
    package = _dict(data.get("package"))
    return _ref(str(package.get("name") or ""), "cargo", str(package.get("version") or "")), needs


def _about(root: Path) -> tuple[PackageRef, dict[str, str], Path]:
    """Name, version, dependencies and folder of the package `archive.arrange` laid out."""
    modules = root / "node_modules"
    if modules.is_dir() and (found := _manifest(modules, "package.json")):
        return (*_npm(found[0]), found[1].parent)
    if found := _manifest(root, "METADATA"):
        return (*_python(found[0]), found[1].parent.parent)
    folder = root / "package"
    if found := _manifest(folder, "PKG-INFO"):
        return (*_python(found[0]), found[1].parent)
    if found := _manifest(folder, "Cargo.toml.orig") or _manifest(folder, "Cargo.toml"):
        real = _manifest(folder, "Cargo.toml") or found
        return (*_cargo(real[0]), real[1].parent)
    return _ref("", "repo", ""), {}, folder if folder.is_dir() else root


def _automatic(root: Path, profile: Profile) -> None:
    """Code that starts without anybody importing the package."""
    selected = [profile.package.ecosystem] if profile.package.ecosystem != "repo" else ["npm", "pypi", "cargo"]
    for ctx in collect_contexts(root, discover(root), selected, scan_installed=True):
        for script in ctx.install_scripts:
            if script.trigger not in ("install", "startup") or " -> " in script.origin:
                continue  # files a hook loads belong to the hook
            command = script.source.strip()[:200] if script.line_offset or script.file_path.endswith(".json") else ""
            what = f"{script.origin}: {command}" if command else script.origin
            if script.file_path.endswith(".pth"):  # the file name often holds the version
                what = "startup file " + re.sub(r"\d+(\.\d+)*", "*", PurePosixPath(script.file_path).name)
            place = script.file_path
            profile.add(Ability("U-INSTALL", what, HIGH, Confidence.MEDIUM, place, script.line_offset, command))


def profile(root: Path) -> Profile:
    """Read the package that `archive.arrange` laid out below `root`."""
    package, dependencies, folder = _about(root)
    result = Profile(package, dependencies=dependencies)
    total = 0
    for here, folders, names in os.walk(folder, followlinks=False):
        folders[:] = sorted(f for f in folders if f not in _SKIPPED_FOLDERS)
        for name in sorted(names):
            path = Path(here, name)
            if path.is_symlink():
                continue
            shown = path.relative_to(folder).as_posix()
            if len(result.files) >= _MAX_FILES or total > _MAX_TOTAL:
                result.gaps.append("the package is too large to compare in full")
                _automatic(root, result)
                return result
            try:
                size = path.stat().st_size
                with path.open("rb") as f:
                    raw = f.read(_MAX_CODE)
            except OSError:
                result.gaps.append(f"{shown} could not be read")
                continue
            total += len(raw)
            read_file(result, shown, raw, size)
    _automatic(root, result)
    return result


def read_file(profile: Profile, name: str, raw: bytes, size: int) -> None:
    """Add what one file can do. `raw` may be only the start of `size` bytes."""
    profile.files[name] = hash(raw)
    suffix = PurePosixPath(name).suffix.lower()
    if suffix in _NATIVE_SUFFIXES and raw.startswith(_NATIVE_MAGIC):
        profile.add(Ability("U-BINARY", "", MEDIUM, Confidence.HIGH, name, 0, f"{size:,} bytes"))
        return
    language = _LANGUAGES.get(suffix)
    if language is None and raw.startswith(b"#!") and not suffix:
        first = raw[:100].split(b"\n")[0]
        language = "js" if b"node" in first else "python" if b"python" in first else "shell"
    if b"\0" in raw[:1000]:
        return
    text = raw.decode("utf-8", "replace")
    for m in _URL_RE.finditer(text[:_MAX_TEXT] if language is None else text):
        profile.domains.add(_address(m.group(1))[1])
    if language is None or name.endswith((".d.ts", ".d.mts", ".d.cts")):
        return
    if size > len(raw):
        profile.gaps.append(f"only the first {len(raw) // 1024 // 1024} MB of {name} was read")
    _read_code(_Source(text, language, name), profile)
