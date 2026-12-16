"""R3 — Behavior of code that runs by itself (B7 escalation lives in core.risk).

Statically analyzes npm lifecycle scripts and the files they load, setup.py
bodies, build.rs, Python startup files, and commands a repository makes an
editor or coding agent run. Pure pattern analysis over
source text — scanned code is NEVER executed.

Calibration note that shapes every pattern here: single signals are often
innocent (telemetry pings, legitimate native-binary downloads at install).
That is why base severities are moderate and the B7 *combination* escalation
(network + env harvest, or network + credential paths, in one script) is
where CRITICAL lives. Each pattern carries an FP note in the catalog.
"""

from __future__ import annotations

import math
import re
from dataclasses import dataclass
from itertools import islice

from stowaway.core.corpus import Corpus
from stowaway.core.models import (
    Confidence,
    Evidence,
    Finding,
    InstallScript,
    ScanContext,
    Severity,
    content_digest,
)

CATALOG = [
    {
        "id": "R3-B1",
        "name": "Network at install",
        "description": "HTTP client / raw socket / DNS APIs or curl/wget invocations inside install-time code.",
        "fp_note": "Legitimate native-module binary downloads at install are common; MEDIUM alone, decisive only in combination (B7).",
    },
    {
        "id": "R3-B2",
        "name": "Environment harvesting",
        "description": "Bulk enumeration of process.env / os.environ / env::vars() in install-time code (single-variable reads do not fire).",
        "fp_note": "Build scripts legitimately read a few known variables; only bulk enumeration fires.",
    },
    {
        "id": "R3-B3",
        "name": "Credential-path access",
        "description": "References to ~/.ssh, ~/.aws/credentials, ~/.npmrc, ~/.pypirc, browser-profile or keychain paths in install-time code.",
        "fp_note": "Rarely legitimate at install time; still worth reading the script before concluding.",
    },
    {
        "id": "R3-B4",
        "name": "Obfuscation",
        "description": "Large base64/hex literals, eval/exec/Function() over decoded or assembled strings, char-code assembly, or abnormally high string entropy in short install scripts.",
        "fp_note": "Minified or bundled legitimate code trips obfuscation heuristics; hence the install-hook scope and entropy thresholds.",
    },
    {
        "id": "R3-B5",
        "name": "Payload drop",
        "description": "Writing executable files, chmod +x, or spawning shells from install context; also base64/hex literals that statically decode to an executable or archive (magic-byte check, HIGH confidence).",
        "fp_note": "chmod/shell-spawn happen in legitimate toolchain setup (MEDIUM). A literal decoding to a native binary in an install hook is rarely innocent (HIGH).",
    },
    {
        "id": "R3-B6",
        "name": "Persistence gestures",
        "description": "Writes to shell rc files, crontab, or startup paths from install context.",
        "fp_note": "Very rarely legitimate at install time.",
    },
    {
        "id": "R3-B7",
        "name": "Combination escalation",
        "description": "Any two of B1/B2/B3 co-occurring in one install script escalate the package to CRITICAL (applied by the risk model).",
        "fp_note": "The combination is far rarer than any single signal — that is the point.",
    },
    {
        "id": "R3-B8",
        "name": "Host reconnaissance",
        "description": "Reads the machine's hostname, user name or network identity (os.hostname, os.userInfo, whoami, platform.node) from install-time code.",
        "fp_note": "Telemetry packages do this too. MEDIUM alone; with network access it is the usual dependency-confusion beacon.",
    },
    {
        "id": "R3-CMD",
        "name": "Custom install commands (setup.py cmdclass)",
        "description": "setup.py overrides install/build commands via cmdclass; arbitrary code runs at install.",
        "fp_note": "Many legitimate projects customize builds; surfaced for review, not condemnation.",
    },
]


@dataclass(frozen=True)
class _Pattern:
    rule_id: str
    regex: re.Pattern[str]
    languages: frozenset[str]
    severity: Severity
    confidence: Confidence
    message: str
    remediation: str


def _p(
    rule_id: str,
    pattern: str,
    languages: str,
    severity: Severity,
    confidence: Confidence,
    message: str,
    remediation: str,
) -> _Pattern:
    return _Pattern(
        rule_id=rule_id,
        regex=re.compile(pattern),
        languages=frozenset(languages.split(",")),
        severity=severity,
        confidence=confidence,
        message=message,
        remediation=remediation,
    )


_REVIEW = "Read the referenced install-time code before installing; if unjustified, remove or replace the package."

_PATTERNS: list[_Pattern] = [
    # ---- B1: network at install -------------------------------------------
    _p(
        "R3-B1",
        r"""(?:require\s*\(\s*|\bfrom\s*|\bimport\s*\(?\s*)['"](?:node:)?(?:https?|http2|net|tls|dns|dgram|axios|got|undici|node-fetch|request|superagent|needle|ws)(?:/promises)?['"]|\bfetch\s*\(|XMLHttpRequest|\bhttps?\.(get|request)\s*\(""",
        "js",
        Severity.MEDIUM,
        Confidence.MEDIUM,
        "install-time JS uses a network API",
        _REVIEW,
    ),
    _p(
        "R3-B1",
        r"\b(curl|wget|Invoke-WebRequest|nc)\b\s+\S",
        "shell,js,python,rust",
        Severity.MEDIUM,
        Confidence.MEDIUM,
        "install-time code invokes a network download tool",
        _REVIEW,
    ),
    _p(
        "R3-B1",
        r"\b(urllib\.request|urllib2|http\.client|requests\.(get|post|request)|socket\.(socket|create_connection)|httpx\.)",
        "python",
        Severity.MEDIUM,
        Confidence.MEDIUM,
        "setup.py-context code uses a network API",
        _REVIEW,
    ),
    _p(
        "R3-B1",
        r"(TcpStream|UdpSocket)::(connect|bind)|reqwest::|ureq::|std::net::",
        "rust",
        Severity.MEDIUM,
        Confidence.MEDIUM,
        "build.rs uses a network API",
        _REVIEW,
    ),
    # ---- B2: environment harvesting (bulk only) ---------------------------
    _p(
        "R3-B2",
        r"JSON\.stringify\s*\(\s*process\.env\s*\)|Object\.(keys|entries|values)\s*\(\s*process\.env\s*\)(?!\s*\.\s*(some|find|includes|indexOf|every|length)\b)|for\s*\(.{0,80}\bin\s+process\.env\s*\)|(?<!env:)(?<!env: )(?<!env=)(?<!env = )\{\s*\.\.\.process\.env\s*\}|Object\.assign\s*\(\s*\{\s*\}\s*,\s*process\.env\s*\)(?!\s*,)",
        "js,shell",
        Severity.MEDIUM,
        Confidence.MEDIUM,
        "install-time JS enumerates the entire environment",
        _REVIEW,
    ),
    _p(
        "R3-B2",
        r"dict\s*\(\s*os\.environ\s*\)|os\.environ\.(items|keys|values)\s*\(|json\.dumps\s*\(\s*(dict\s*\(\s*)?os\.environ",
        "python",
        Severity.MEDIUM,
        Confidence.MEDIUM,
        "setup.py-context code enumerates the entire environment",
        _REVIEW,
    ),
    _p(
        "R3-B2",
        r"env::vars\s*\(\s*\)|std::env::vars",
        "rust",
        Severity.MEDIUM,
        Confidence.MEDIUM,
        "build.rs enumerates the entire environment",
        _REVIEW,
    ),
    _p(
        "R3-B2",
        r"\benv\s*\|\s*(curl|nc|base64)|printenv\s*\|\s*\S",
        "shell",
        Severity.MEDIUM,
        Confidence.MEDIUM,
        "install hook pipes the environment into another command",
        _REVIEW,
    ),
    # ---- B3: credential-path access ---------------------------------------
    _p(
        "R3-B3",
        r"""\.ssh[/\\]|\.aws[/\\]credentials|\.npmrc|\.pypirc|\.netrc|\.docker[/\\]config\.json|\.kube[/\\]config|Library[/\\]Keychains|Login Data|\.mozilla[/\\]firefox|AppData[/\\\\]+(Local|Roaming)[/\\\\]+(Google|Mozilla|BraveSoftware)""",
        "js,shell,python,rust",
        Severity.HIGH,
        Confidence.HIGH,
        "install-time code references credential or browser-profile paths",
        "Credential stores have no business in install hooks; treat as hostile until proven otherwise.",
    ),
    _p(
        "R3-B3",
        r"\bgh\s+auth\s+token|gcloud\s+(auth\s+print-|config\s+config-helper)|az\s+account\s+get-access-token|azd\s+auth\s+token|aws\s+configure\s+export-credentials|security\s+find-(generic|internet)-password|169\.254\.(169\.254|170\.2)|metadata\.google\.internal|/proc/(self|\d+|\$\w+)/(environ|mem)\b|\btrufflehog\b|-/npm/v1/tokens",
        "js,shell,python,rust",
        Severity.HIGH,
        Confidence.HIGH,
        "install-time code asks credential tools or a cloud metadata service for tokens",
        "No package needs your cloud or GitHub token to install; treat as hostile until proven otherwise.",
    ),
    # ---- B4: obfuscation --------------------------------------------------
    _p(
        "R3-B4",
        # The second form is one blob wrapped over several adjacent literals.
        r"""['"][A-Za-z0-9+/]{120,}={0,2}['"]|['"][A-Za-z0-9+/]{40,}['"](?:[\s+\\]*['"][A-Za-z0-9+/]{4,}={0,2}['"]){2,}""",
        "js,shell,python,rust",
        Severity.HIGH,
        Confidence.MEDIUM,
        "install-time code embeds a large base64-like literal",
        "Decode and read the blob (safely, offline). Large opaque literals in install hooks are a common payload container.",
    ),
    _p(
        "R3-B4",
        r"""['"](?:\\x[0-9a-fA-F]{2}){40,}['"]|['"][0-9a-fA-F]{160,}['"]""",
        "js,shell,python,rust",
        Severity.HIGH,
        Confidence.MEDIUM,
        "install-time code embeds a large hex-encoded literal",
        "Decode and read the blob (safely, offline).",
    ),
    _p(
        "R3-B4",
        r"""\beval\s*\(\s*(atob|Buffer\.from|String\.fromCharCode|decodeURIComponent|unescape)|new\s+Function\s*\((?!\s*['"]return (this|import))|\bFunction\s*\(\s*['"](?!return this)|\[\s*['"]e['"]\s*\+\s*['"]v['"]""",
        "js,shell",
        Severity.HIGH,
        Confidence.HIGH,
        "install-time JS evaluates decoded or assembled strings",
        "eval-of-decoded-content in an install hook is a classic loader shape; do not install without reading the decoded content.",
    ),
    _p(
        "R3-B4",
        r"\bexec\s*\(\s*(base64\.b64decode|codecs\.decode|bytes\.fromhex|compile\s*\()|eval\s*\(\s*base64\.b64decode",
        "python",
        Severity.HIGH,
        Confidence.HIGH,
        "setup.py-context code executes decoded content",
        "exec-of-decoded-content at install time is a classic loader shape; do not install without reading the decoded content.",
    ),
    _p(
        "R3-B4",
        r"String\.fromCharCode\s*\((?:\s*\d+\s*,){8,}",
        "js,shell",
        Severity.HIGH,
        Confidence.HIGH,
        "install-time JS assembles a string from character codes",
        "Char-code assembly exists to defeat grep; reconstruct the string and read it.",
    ),
    _p(
        "R3-B4",
        r"\beval\s*\(\s*(await\s+)?\(?\s*(await\s+)?fetch\s*\(|\bexec\s*\(\s*(requests\.get|urllib\.request\.urlopen|urlopen|httpx\.get)\s*\(",
        "js,shell,python",
        Severity.CRITICAL,
        Confidence.HIGH,
        "code downloads a program and executes it directly",
        "Whoever controls that URL controls this machine. Do not install.",
    ),
    _p(
        "R3-B4",
        r"\b(curl|wget)\b[^\n|;]{0,300}\|\s*(sudo\s+)?(ba|z|da)?sh\b|\b(iwr|irm|Invoke-WebRequest|Invoke-RestMethod)\b[^\n|;]{0,300}\|\s*(iex|Invoke-Expression)\b",
        "js,shell,python,rust",
        Severity.HIGH,
        Confidence.HIGH,
        "code pipes a download straight into a shell",
        "Whoever controls that URL controls this machine. Read the script and pin a checksum.",
    ),
    # ---- B8: host reconnaissance ------------------------------------------
    _p(
        "R3-B8",
        r"""\bos\.(hostname|userInfo|networkInterfaces)\s*\(|\b(exec|execSync|spawn|spawnSync|execFile|execFileSync|system|popen|run|check_output)\s*\(\s*\[?\s*['"](whoami|hostname|id|ifconfig|ipconfig|systeminfo)\b""",
        "js",
        Severity.MEDIUM,
        Confidence.MEDIUM,
        "install-time JS identifies the machine or its user",
        _REVIEW,
    ),
    _p(
        "R3-B8",
        r"""\b(socket\.gethostname|platform\.node|getpass\.getuser|os\.getlogin)\s*\(|\b(system|popen|run|check_output|Popen)\s*\(\s*\[?\s*['"](whoami|hostname|id|ifconfig|ipconfig|systeminfo)\b""",
        "python",
        Severity.MEDIUM,
        Confidence.MEDIUM,
        "install-time Python identifies the machine or its user",
        _REVIEW,
    ),
    # ---- B5: payload drop -------------------------------------------------
    _p(
        "R3-B5",
        r"chmod\s+\+x|chmod\s+0?7[0-7][0-7]|os\.chmod\s*\([^)]*0o7|fs\.chmodSync?\s*\([^)]*(0o7|755)",
        "js,shell,python,rust",
        # Every package that ships a native binary does this after unpacking
        # it. With a download in the same hook it corroborates to P1.
        Severity.MEDIUM,
        Confidence.MEDIUM,
        "install-time code marks files executable",
        _REVIEW,
    ),
    _p(
        "R3-B5",
        r"""child_process[^\n]{0,200}\b(exec|execSync|spawn|spawnSync)\s*\(\s*['"](sh|bash|/bin/sh|/bin/bash|cmd|powershell)|subprocess\.(run|call|Popen)\s*\(\s*\[?\s*['"](sh|bash|/bin/sh|cmd|powershell)|Command::new\s*\(\s*"(sh|bash|/bin/sh|cmd|powershell)""",
        "js,shell,python,rust",
        Severity.HIGH,
        Confidence.MEDIUM,
        "install-time code spawns a shell",
        _REVIEW,
    ),
    # ---- B6: persistence gestures -----------------------------------------
    _p(
        "R3-B6",
        r"""\.(bashrc|zshrc|bash_profile|profile)\b|crontab\s|/etc/cron|LaunchAgents|systemd[/\\]system|\.config[/\\]autostart|Start Menu[/\\\\]+Programs[/\\\\]+Startup|CurrentVersion[/\\\\]+Run""",
        "js,shell,python,rust",
        Severity.HIGH,
        Confidence.MEDIUM,
        "install-time code touches shell rc / cron / startup locations",
        "Persistence has no place in package installation; treat as hostile until proven otherwise.",
    ),
]

# The one HIGH-severity pattern specific enough to judge ordinary library code.
_EXEC_DECODED = next(p for p in _PATTERNS if "executes decoded content" in p.message)

# Entropy heuristic (B4): short scripts whose long string literals average
# high Shannon entropy. Literals with spaces in them are prose, not payloads.
_STRING_LITERAL_RE = re.compile(r"""['"]([^'"\s]{20,})['"]""")
_ENTROPY_THRESHOLD = 4.7  # bits/char; English text ~4.1, random base64 ~5.9
_ENTROPY_MIN_TOTAL = 200  # only consider scripts with enough literal content
_ENTROPY_MAX_SCRIPT = 4000  # "short script" scope

# javascript-obfuscator renames everything to _0x1a2b3c; people do not.
_OBFUSCATOR_RE = re.compile(r"\b_0x[0-9a-f]{4,6}\b")
_OBFUSCATOR_MIN = 20
# Install hooks are short. A bundle this size cannot be reviewed, and is how
# recent worms ship.
_HUGE_HOOK_BYTES = 500_000
# Python runs __init__ modules on every import, so ordinary library code lives
# there. _scan_script judges it by the two "runs downloaded code" patterns only.


def shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    counts: dict[str, int] = {}
    for ch in s:
        counts[ch] = counts.get(ch, 0) + 1
    n = len(s)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


# Decoded-payload inspection (B5): statically decode long base64/hex literals
# and check the FIRST bytes against known executable / archive magic numbers.
# The blob is decoded, never executed. A decoded native binary or archive in an
# install hook is a far stronger signal than raw entropy — this is the check
# GuardDog and OSSGadget both perform.
_B64_LITERAL_RE = re.compile(r"""['"]([A-Za-z0-9+/]{40,}={0,2})['"]""")
_HEX_LITERAL_RE = re.compile(r"""['"]((?:[0-9a-fA-F]{2}){20,})['"]""")

# (magic bytes, human label). Checked as a prefix of the decoded content.
_MAGIC_SIGNATURES: tuple[tuple[bytes, str], ...] = (
    (b"MZ", "a Windows PE/DOS executable"),
    (b"\x7fELF", "a Linux ELF executable"),
    (b"\xca\xfe\xba\xbe", "a Mach-O / Java class binary"),
    (b"\xcf\xfa\xed\xfe", "a Mach-O executable"),
    (b"\xfe\xed\xfa\xce", "a Mach-O executable"),
    (b"PK\x03\x04", "a ZIP archive"),
    (b"\x1f\x8b", "a gzip stream"),
    (b"BZh", "a bzip2 stream"),
    (b"\xfd7zXZ", "an xz stream"),
    (b"7z\xbc\xaf", "a 7-Zip archive"),
    (b"#!", "a script with a shebang"),
)


# We only need the leading bytes to match a magic number, so decode a small
# prefix rather than the whole (potentially ~1 MB) literal. This bounds CPU and
# memory regardless of blob size — a defense against decode-amplification.
_MAGIC_PREFIX_CHARS = 24  # b64: 24 chars -> 18 bytes; hex: 24 chars -> 12 bytes


def _decode_b64(blob: str) -> bytes | None:
    import base64
    import binascii

    # 24 chars is a multiple of 4, so the prefix decodes cleanly with no padding.
    prefix = blob[:_MAGIC_PREFIX_CHARS]
    try:
        return base64.b64decode(prefix, validate=True)
    except (binascii.Error, ValueError):
        return None


def _decode_hex(blob: str) -> bytes | None:
    prefix = blob[:_MAGIC_PREFIX_CHARS]  # even length -> clean hex decode
    try:
        return bytes.fromhex(prefix)
    except ValueError:
        return None


def _match_magic(decoded: bytes) -> str | None:
    for magic, label in _MAGIC_SIGNATURES:
        if decoded.startswith(magic):
            return label
    return None


def _scan_decoded_payloads(script: InstallScript) -> list[Finding]:
    """Decode long base64/hex literals and flag ones that unpack to an
    executable or archive. Offline, static — nothing is run."""
    findings: list[Finding] = []
    fired: set[int] = set()
    for regex, decoder in ((_B64_LITERAL_RE, _decode_b64), (_HEX_LITERAL_RE, _decode_hex)):
        for m in regex.finditer(script.source):
            decoded = decoder(m.group(1))
            if not decoded:
                continue
            label = _match_magic(decoded)
            if label is None:
                continue
            line = _line_of(script.source, m.start())
            if script.line_offset and line == 1:
                line = script.line_offset
            if line in fired:
                continue
            fired.add(line)
            findings.append(
                Finding(
                    rule_id="R3-B5",
                    package=script.package,
                    evidence=Evidence(
                        file_path=script.file_path,
                        line=line,
                        snippet=f"embedded literal decodes to {label} "
                        f"(magic {decoded[:4].hex()})",
                    ),
                    confidence=Confidence.HIGH,
                    severity=Severity.HIGH,
                    message=(
                        f"install-time code embeds a literal that decodes to "
                        f"{label} (origin: {script.origin})"
                    ),
                    remediation=(
                        "A native binary or archive packed into an install "
                        "hook is a payload-drop pattern; do not install "
                        "without extracting and examining it (offline)."
                    ),
                    content_hash=content_digest(script.source),
                )
            )
    return findings


def _line_of(source: str, index: int) -> int:
    return source.count("\n", 0, index) + 1


def _in_comment(source: str, index: int, language: str) -> bool:
    """Whether the match sits on a line that is nothing but comment.

    Judged line by line on purpose. Tracking block comments across a file
    would let one unbalanced `/*` inside a string hide everything after it."""
    start = source.rfind("\n", 0, index) + 1
    head = source[start : start + 200].lstrip()
    if language in ("python", "shell"):
        return head.startswith("#")
    if head.startswith("//"):
        return True
    # A JSDoc continuation line, as long as the run of them opens with `/*`.
    for _ in range(400):
        if head.startswith("/*"):
            return "*/" not in source[start:index]
        if not head.startswith("*") or start == 0:
            return False
        start = source.rfind("\n", 0, start - 1) + 1
        head = source[start : start + 200].lstrip()
    return False


def _snippet(source: str, index: int) -> str:
    start = source.rfind("\n", 0, index) + 1
    end = source.find("\n", index)
    if end == -1:
        end = len(source)
    return source[start:end].strip()[:200]


def _whole_script(
    script: InstallScript,
    digest: str,
    severity: Severity,
    confidence: Confidence,
    snippet: str,
    message: str,
    remediation: str,
) -> Finding:
    return Finding(
        rule_id="R3-B4",
        package=script.package,
        evidence=Evidence(script.file_path, script.line_offset or 1, snippet),
        confidence=confidence,
        severity=severity,
        message=f"{message} (origin: {script.origin})",
        remediation=remediation,
        content_hash=digest,
    )


def _scan_script(script: InstallScript) -> list[Finding]:
    findings: list[Finding] = []
    fired: set[tuple[str, str, int]] = set()
    digest = content_digest(script.source)
    import_time = script.trigger == "import"
    for pat in _PATTERNS:
        if script.language not in pat.languages:
            continue
        if import_time and (pat.rule_id != "R3-B4" or pat.severity < Severity.CRITICAL) and pat is not _EXEC_DECODED:
            continue
        for m in pat.regex.finditer(script.source):
            if _in_comment(script.source, m.start(), script.language):
                continue
            line = _line_of(script.source, m.start())
            if script.line_offset and line == 1:
                line = script.line_offset
            key = (pat.rule_id, script.file_path, line)
            if key in fired:
                continue
            fired.add(key)
            findings.append(
                Finding(
                    rule_id=pat.rule_id,
                    package=script.package,
                    evidence=Evidence(
                        file_path=script.file_path,
                        line=line,
                        snippet=_snippet(script.source, m.start()),
                    ),
                    confidence=pat.confidence,
                    severity=pat.severity,
                    message=f"{pat.message} (origin: {script.origin})",
                    remediation=pat.remediation,
                    content_hash=digest,
                )
            )
            break  # one finding per pattern per script keeps output readable

    if import_time:
        return findings

    obfuscated = sum(1 for _ in islice(_OBFUSCATOR_RE.finditer(script.source), _OBFUSCATOR_MIN))
    if obfuscated >= _OBFUSCATOR_MIN:
        findings.append(
            _whole_script(
                script, digest, Severity.HIGH, Confidence.HIGH,
                f"{_OBFUSCATOR_MIN}+ identifiers like _0x1a2b3c",
                "install-time JS was processed by an obfuscator",
                "Legitimate packages have no reason to obfuscate an install hook; do not install.",
            )
        )  # fmt: skip
    size = max(script.full_size, len(script.source))
    if size > _HUGE_HOOK_BYTES:
        findings.append(
            _whole_script(
                script, digest, Severity.MEDIUM, Confidence.MEDIUM,
                f"{size / 1_000_000:.1f} MB script",
                "install hook loads a very large bundle",
                "Compare the file with the project's source repository before installing.",
            )
        )  # fmt: skip

    # Decoded-payload magic-byte inspection (stronger than entropy).
    findings.extend(_scan_decoded_payloads(script))

    # Entropy heuristic, scoped to short scripts.
    if len(script.source) <= _ENTROPY_MAX_SCRIPT and not script.file_path.endswith(".gyp"):
        literals = [m.group(1) for m in _STRING_LITERAL_RE.finditer(script.source)]
        blob = "".join(literals)
        if len(blob) >= _ENTROPY_MIN_TOTAL:
            entropy = shannon_entropy(blob)
            if entropy >= _ENTROPY_THRESHOLD and not any(
                f.rule_id == "R3-B4" for f in findings
            ):
                findings.append(
                    Finding(
                        rule_id="R3-B4",
                        package=script.package,
                        evidence=Evidence(
                            file_path=script.file_path,
                            line=script.line_offset or 1,
                            snippet=f"string-literal entropy {entropy:.2f} bits/char over {len(blob)} chars",
                        ),
                        confidence=Confidence.LOW,
                        severity=Severity.HIGH,
                        message=(
                            "short install script carries abnormally "
                            "high-entropy string content (origin: "
                            f"{script.origin})"
                        ),
                        remediation=(
                            "High-entropy literals in a short install script "
                            "suggest packed or encoded content; read it "
                            "before installing."
                        ),
                        content_hash=digest,
                    )
                )
    return findings


def run(ctx: ScanContext, corpus: Corpus) -> list[Finding]:
    findings: list[Finding] = []
    for script in ctx.install_scripts:
        findings.extend(_scan_script(script))
    return findings
