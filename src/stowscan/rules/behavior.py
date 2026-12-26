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
from bisect import bisect_right
from collections.abc import Iterator
from dataclasses import dataclass
from itertools import islice

from stowscan.core.corpus import Corpus
from stowscan.core.models import (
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
        "id": "R3-B9",
        "name": "Known drop point",
        "description": "Install-time code contacts a service made for receiving callbacks (oastify.com, oast.fun, webhook.site, Discord and Telegram bot hooks, tunnels, paste sites), or hides data in DNS lookups.",
        "fp_note": "Security researchers use the same services to prove dependency confusion without harm. No published package should contact one while installing.",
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
        "shell",
        Severity.MEDIUM,
        Confidence.MEDIUM,
        "install-time code invokes a network download tool",
        _REVIEW,
    ),
    # In other languages the word also turns up in prose, so ask for an argument.
    _p(
        "R3-B1",
        r"""\b(curl|wget|Invoke-WebRequest)\b\s+(-{1,2}\w|\\?['"]?https?:|\\?['"]?[$%{]|\\?['"]\s*[+%,)]|[\w-]{1,60}(\.[\w-]{1,60}){1,6}/)|\bnc\s+(-\w|[\w.-]{1,80}\s+\d{2,5}\b)""",
        "js,python,rust",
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
        "compile-time Rust code uses a network API",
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
        "compile-time Rust code enumerates the entire environment",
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
        r"\bgh\s+auth\s+token|gcloud\s+(auth\s+print-|config\s+config-helper)|az\s+account\s+get-access-token|azd\s+auth\s+token|aws\s+configure\s+export-credentials|security\s+find-(generic|internet)-password|169\.254\.(169\.254|170\.2)|metadata\.google\.internal|/proc/(self|\d+|\$\w+)/(environ|mem)\b|/etc/(passwd|shadow)\b|\btrufflehog\b|-/npm/v1/tokens",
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
        r"""\b(exec|eval)\s*\(\s*[^\n;#]{0,120}?\b(b64decode|b85decode|b32decode|a85decode|unhexlify|fromhex|codecs\.decode|decompress|decrypt|marshal\.loads)\s*\(|__import__\s*\(\s*['"](zlib|marshal|base64|lzma|bz2)['"]\s*\)\s*\.|\bexec\s*\(\s*['"]{0,3}\s*\.join\s*\([^\n]{0,60}\bchr\b""",
        "python",
        Severity.HIGH,
        Confidence.HIGH,
        "setup.py-context code executes decoded content",
        "exec-of-decoded-content at install time is a classic loader shape; do not install without reading the decoded content.",
    ),
    _p(
        "R3-B4",
        # "http://" and "https://" in base64 always start the same way.
        r"""['"`](aHR0cHM6Ly|aHR0cDovL)[A-Za-z0-9+/=_-]{2,}""",
        "js,shell,python,rust",
        Severity.HIGH,
        Confidence.HIGH,
        "code hides a web address in base64",
        "An address is only encoded to keep people and scanners from seeing it. Decode it and look.",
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
    _p(
        "R3-B4",
        r"\bbase64['\"]?\s+(-d|-D|--decode)\b[^\n;]{0,60}\|\s*(sudo\s+)?(ba|z|da)?sh\b",
        "js,shell,python,rust",
        Severity.HIGH,
        Confidence.HIGH,
        "code decodes hidden text straight into a shell",
        "Decode the text yourself (offline) and read it. Nobody hides a command that is harmless.",
    ),
    # ---- B8: host reconnaissance ------------------------------------------
    _p(
        "R3-B8",
        r"""\bos\.(hostname|userInfo|networkInterfaces)\b|\b(exec|execSync|spawn|spawnSync|execFile|execFileSync|system|popen|run|check_output)\s*\(\s*\[?\s*['"](whoami|hostname|id|ifconfig|ipconfig|systeminfo)\b""",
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
    _p(
        "R3-B8",
        r"""\$\((whoami|hostname|id|uname|ifconfig|ip a)\b|`(whoami|hostname|id|uname)\b|(?<![.\w])(whoami|uname -a)\s*(\||>|&&)|%(USERNAME|COMPUTERNAME|USERDOMAIN)%|\$env:(USERNAME|COMPUTERNAME)""",
        "shell,js,python",
        Severity.MEDIUM,
        Confidence.MEDIUM,
        "install-time command identifies the machine or its user",
        _REVIEW,
    ),
    # ---- B9: drop points --------------------------------------------------
    _p(
        "R3-B9",
        r"""\bdns\w{0,12}\.(?:promises\.)?(?:resolve\w{0,8}|lookup)\s*\(\s*(?:['"][^'"\n]{0,80}['"]\s*\+|[\w.$]{1,60}\s*\+|`[^`\n]{0,200}\$\{)|\bdns\w{0,12}\.(?:promises\.)?resolve\w{0,8}\s*\(\s*[\w$]{1,60}\s*,""",
        "js",
        Severity.HIGH,
        Confidence.MEDIUM,
        "code assembles the names it looks up in DNS, a common way to send data out unseen",
        "Find out what the name contains. DNS lookups pass firewalls that block other traffic.",
    ),
    _p(
        "R3-B9",
        r"""(?i)\b(oastify\.com|burpcollaborator\.net|interact\.sh|oast\.(fun|pro|live|site|online|me)|canarytokens\.(com|org)|dnslog\.cn|ceye\.io|eyes\.sh|requestbin\.(net|com)|bxss\.(in|me)|xss\.ht|0wn\.sh)\b""",
        "js,shell,python,rust",
        Severity.HIGH,
        Confidence.HIGH,
        "code reports to a callback service used for testing attacks",
        "Treat the machine as identified to a stranger. Do not install; rotate secrets if it already ran.",
    ),
    _p(
        "R3-B9",
        r"""(?i)\bwebhook\.site\b|\bpipedream\.net\b|\bdiscord(app)?\.com/api/webhooks/|\bapi\.telegram\.org/bot|\b[\w-]{1,63}\.(ngrok\.io|ngrok-free\.app|ngrok\.app|trycloudflare\.com|serveo\.net|loca\.lt)\b|\b(pastebin\.com/raw|hastebin\.com/raw|rentry\.co/\w{1,40}/raw|transfer\.sh|gofile\.io|file\.io|anonfiles\.com|beeceptor\.com|hookdeck\.com|requestcatcher\.com|postb\.in)\b""",
        "js,shell,python,rust",
        Severity.HIGH,
        Confidence.HIGH,
        "install-time code contacts an anonymous drop or paste service",
        "No package needs one of these to install. Read what is sent or fetched before going further.",
    ),
    _p(
        "R3-B9",
        r"(?i)discord(app)?\.com/api/(v\d{1,2}/)?webhooks/\d{15,21}/[\w-]{30,}|api\.telegram\.org/bot\d{8,11}:[\w-]{30,}|webhook\.site/[0-9a-f]{8}-[0-9a-f-]{20,30}",
        "js,shell,python,rust",
        Severity.HIGH,
        Confidence.HIGH,
        "code carries someone's private webhook address",
        "Whatever it sends goes to one person's inbox. Do not install; rotate secrets if it already ran.",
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
    _p(
        "R3-B5",
        r"/dev/tcp/|\bbash\s+-i\b|\bnc(at)?\s+(-\w+\s+){0,4}-\w*e\b|\.pipe\s*\(\s*\w{1,30}\.stdin\b[^\n]{0,80}\n?[^\n]{0,80}\.stdout\.pipe\s*\(|\bos\.dup2\s*\(\s*\w{1,30}\.fileno\(\)\s*,\s*[012]\s*\)",
        "js,shell,python,rust",
        Severity.HIGH,
        Confidence.HIGH,
        "code opens a remote shell",
        "This hands control of the machine to someone else. Do not install.",
    ),
    _p(
        "R3-B5",
        r"""(?i)\b(rundll32|regsvr32|mshta|bitsadmin|certutil\s+-(urlcache|decode)|schtasks\s*/create)\b|\brund['"]\s*\+\s*['"]ll32|powershell(\.exe)?['"\s,]{1,6}[^\n]{0,80}-(e|en|enc|encodedcommand)['"\s]|-windowstyle['"\s,]{1,6}hidden""",
        "js,shell,python,rust",
        Severity.HIGH,
        Confidence.HIGH,
        "install-time code runs a Windows tool that attackers use to launch payloads",
        "No package needs this to install. Do not install.",
    ),
    _p(
        "R3-B5",
        r"detached\s*:\s*(true|!0)|creationflags\s*=\s*[^\n]{0,60}(DETACHED_PROCESS|CREATE_NO_WINDOW|0x08000000)|start_new_session\s*=\s*True|\bnohup\s+\S",
        "js,shell,python",
        Severity.MEDIUM,
        Confidence.MEDIUM,
        "install-time code leaves a process running in the background",
        _REVIEW,
    ),
    # ---- B6: persistence gestures -----------------------------------------
    _p(
        "R3-B6",
        r"""\.(bashrc|zshrc|bash_profile)\b|[/~'"`]\.profile\b|crontab\s|/etc/cron|LaunchAgents|systemd[/\\](system|user)|systemctl\s+(--user\s+)?(enable|start|daemon-reload)|launchctl\s+(load|bootstrap)|\.config[/\\]autostart|Start Menu[/\\\\]+Programs[/\\\\]+Startup|CurrentVersion[/\\\\]+Run""",
        "js,shell,python,rust",
        Severity.HIGH,
        Confidence.MEDIUM,
        "install-time code touches shell rc / cron / startup locations",
        "Persistence has no place in package installation; treat as hostile until proven otherwise.",
    ),
]

# Python runs __init__ modules on every import, so ordinary library code lives
# there. Only patterns that no library has a reason for may judge it.
_AT_IMPORT = tuple(
    p
    for p in _PATTERNS
    if p.severity == Severity.CRITICAL
    or any(text in p.message for text in ("executes decoded content", "web address in base64", "callback service", "private webhook address", "opens a remote shell"))
)

# An imported library may well be able to do this; only the hook doing it counts.
_IN_THE_HOOK_ONLY = "leaves a process running in the background"

# Entropy heuristic (B4). Literals with spaces in them are prose, not payloads.
_STRING_LITERAL_RE = re.compile(r"""['"]([^'"\s]{80,})['"]""")
_ENTROPY_THRESHOLD = 4.7  # bits/char; English text ~4.1, random base64 ~5.9
_ENTROPY_MAX_SCRIPT = 4000  # "short script" scope

# javascript-obfuscator renames everything to _0x1a2b3c; people do not.
_OBFUSCATOR_RE = re.compile(r"\b_0x[0-9a-f]{4,6}\b")
_OBFUSCATOR_MIN = 20
# Install hooks are short. A bundle this size cannot be reviewed, and is how
# recent worms ship.
_HUGE_HOOK_BYTES = 500_000


# A packed program: an encoded block of this size next to exec or eval.
# AGFzbQ is the start of every WebAssembly module, which bundlers embed like this.
_RUNS_TEXT_RE = re.compile(r"(?<![\w.])(exec|eval)\s*\(")
_PACKED_RE = re.compile(r"""['"](?!AGFzbQ)(?:[A-Za-z0-9+/=_-]{2000}|[\d ,]{2000})|(?:\\(?:x[0-9a-fA-F]{2}|[0-7]{2,3})){120}""")

# What a .pth file has no reason to do. Legitimate ones import a module and call it.
_PTH_ACTS_RE = re.compile(
    r"\b(exec|eval|compile)\s*\(|\b(urlopen|urlretrieve|b64decode)\b|\.(run|Popen|call|check_output|system|popen)\s*\("
)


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
    if end - start > 400 and index - start > 60:  # minified: show the match, not the start
        return "…" + source[index - 30 : min(end, index + 170)].strip()
    return source[start:end].strip()[:200]


def _worded(message: str, trigger: str) -> str:
    """`install-time code ...` is wrong for code that an editor or an import starts."""
    return message if trigger == "install" else message.replace("install-time", "auto-run", 1)


def _whole_script(
    script: InstallScript,
    digest: str,
    severity: Severity,
    confidence: Confidence,
    snippet: str,
    message: str,
    remediation: str,
    rule_id: str = "R3-B4",
) -> Finding:
    return Finding(
        rule_id=rule_id,
        package=script.package,
        evidence=Evidence(script.file_path, script.line_offset or 1, snippet),
        confidence=confidence,
        severity=severity,
        message=f"{message} (origin: {script.origin})",
        remediation=remediation,
        content_hash=digest,
    )


# "cu" + "rl": a word split so that a search does not find it.
_JOIN_RE = re.compile(r"""['"`]\s{0,20}\+\s{0,20}['"`]""")


def _joined_strings(source: str) -> tuple[str, list[tuple[int, int]]]:
    """The source with string pieces that are added together written as one, and
    (position in it, position in the original) wherever the two shift."""
    parts: list[str] = []
    shifts: list[tuple[int, int]] = []
    at = length = 0
    for m in _JOIN_RE.finditer(source):
        parts.append(source[at : m.start()])
        length += m.start() - at
        at = m.end()
        shifts.append((length, at))
    parts.append(source[at:])
    return "".join(parts), shifts


def _split_words(script: InstallScript, tried: list[_Pattern]) -> Iterator[tuple[_Pattern, int]]:
    """Patterns that match only once the pieces are put together, with the
    position in the original source. Only keywords count: long literals are
    wrapped over several lines for honest reasons."""
    if script.language not in ("js", "python") or not _JOIN_RE.search(script.source):
        return
    text, shifts = _joined_strings(script.source)
    starts = [new for new, _ in shifts]
    for pat in tried:
        if "embeds a large" in pat.message:
            continue
        for m in pat.regex.finditer(text):
            first, last = bisect_right(starts, m.start()), bisect_right(starts, m.end())
            if first == last:
                continue  # no join inside the match: it was already visible
            new, old = shifts[first - 1] if first else (0, 0)
            yield pat, old + m.start() - new
            break


def _scan_script(script: InstallScript) -> list[Finding]:
    findings: list[Finding] = []
    fired: set[tuple[str, str, int]] = set()
    digest = content_digest(script.source)
    import_time = script.trigger == "import"
    unmatched: list[_Pattern] = []
    for pat in _PATTERNS:
        if script.language not in pat.languages:
            continue
        if import_time and pat not in _AT_IMPORT:
            continue
        if script.imported and pat.message.endswith(_IN_THE_HOOK_ONLY):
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
                    message=f"{_worded(pat.message, script.trigger)} (origin: {script.origin})",
                    remediation=pat.remediation,
                    content_hash=digest,
                )
            )
            break  # one finding per pattern per script keeps output readable
        else:
            unmatched.append(pat)

    for pat, index in _split_words(script, unmatched):
        if _in_comment(script.source, index, script.language):
            continue
        findings.append(
            Finding(
                rule_id=pat.rule_id,
                package=script.package,
                evidence=Evidence(
                    script.file_path, _line_of(script.source, index), _snippet(script.source, index)
                ),
                confidence=pat.confidence,
                severity=pat.severity,
                message=(
                    f"{_worded(pat.message, script.trigger)}, spelled in pieces that are joined "
                    f"when it runs (origin: {script.origin})"
                ),
                remediation=pat.remediation,
                content_hash=digest,
            )
        )

    packed = _PACKED_RE.search(script.source) if _RUNS_TEXT_RE.search(script.source) else None
    if packed and script.language in ("js", "python") and not any(f.severity >= Severity.HIGH for f in findings):
        findings.append(
            _whole_script(
                script, digest, Severity.HIGH, Confidence.HIGH, _snippet(script.source, packed.start())[:60],
                "code carries a large encoded block and a call that executes text",
                "This is how packed malware looks. Do not install without knowing what the block decodes to.",
            )
        )  # fmt: skip
    if script.file_path.endswith(".pth") and (acts := _PTH_ACTS_RE.search(script.source)):
        findings.append(
            _whole_script(
                script, digest, Severity.HIGH, Confidence.HIGH, _snippet(script.source, acts.start()),
                "a Python startup file downloads, decodes or launches code every time Python starts",
                "A .pth file should only add folders to the import path. Delete the environment and "
                "rotate the secrets this machine can read.",
                rule_id="R3-B5",
            )
        )  # fmt: skip

    obfuscated = sum(1 for _ in islice(_OBFUSCATOR_RE.finditer(script.source), _OBFUSCATOR_MIN))
    if obfuscated >= _OBFUSCATOR_MIN:
        findings.append(
            _whole_script(
                script, digest, Severity.HIGH, Confidence.HIGH,
                f"{_OBFUSCATOR_MIN}+ identifiers like _0x1a2b3c",
                "JS was processed by an obfuscator",
                "A package has no honest reason to hide its code this way; do not install.",
            )
        )  # fmt: skip
    if import_time:
        return findings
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

    # One long random-looking string in a short script. Judged per string: many
    # ordinary words joined together look random too.
    if len(script.source) <= _ENTROPY_MAX_SCRIPT and not any(f.rule_id == "R3-B4" for f in findings):
        for m in _STRING_LITERAL_RE.finditer(script.source):
            entropy = shannon_entropy(m.group(1))
            if entropy >= _ENTROPY_THRESHOLD and "/" not in m.group(1)[:8]:
                findings.append(
                    _whole_script(
                        script, digest, Severity.HIGH, Confidence.LOW,
                        f"string-literal entropy {entropy:.2f} bits/char over {len(m.group(1))} chars",
                        "short install script carries a long random-looking string",
                        "Packed or encoded content looks like this. Read it before installing.",
                    )
                )  # fmt: skip
                break
    return findings


def run(ctx: ScanContext, corpus: Corpus) -> list[Finding]:
    # A file often runs from two hooks (preinstall and postinstall). Say it once.
    findings: dict[tuple, Finding] = {}
    for script in ctx.install_scripts:
        for f in _scan_script(script):
            message = f.message.partition(" (origin:")[0]
            key = (f.package, f.rule_id, message, f.evidence.file_path, f.evidence.line, f.evidence.snippet)
            findings.setdefault(key, f)
    return list(findings.values())
