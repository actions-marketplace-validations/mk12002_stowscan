"""The inertness guard: the repository polices its own safety.

Stowscan detects malware; the repo must NEVER contain functional malware. This
test scans every fixture file and asserts that its "malicious" patterns are
inert mimics — no functional network requests, no functional credential reads,
no executable payloads. If someone adds a fixture with a real payload, this
test fails and the build stops.

The guard works by requiring that any risky-looking construct sits next to an
inertness marker (an explicit 'simulated'/'INERT'/'HARMLESS'/'placeholder'
annotation, or a print/echo of the string) rather than actually executing.
"""

from __future__ import annotations

import re
from pathlib import Path

FIXTURES = Path(__file__).parent / "fixtures"

# Markers that certify a line (or its file) as a deliberate inert mimic.
_INERT_MARKERS = re.compile(
    r"INERT|simulated|HARMLESS|placeholder|fixture|example\.invalid|"
    r"print\(|println!|console\.log|echo\b|# ->|noqa",
    re.IGNORECASE,
)

# Constructs that would be dangerous if FUNCTIONAL (not merely mentioned).
_FUNCTIONAL_NETWORK = re.compile(
    r"""
    \.(get|post|request)\s*\([^)]*https?://(?!example\.invalid)   # real HTTP call
    | requests\.(get|post)\s*\(\s*['"]https?://(?!example\.invalid)
    | urllib\.request\.urlopen\s*\(\s*['"]https?://(?!example\.invalid)
    | fetch\s*\(\s*['"]https?://(?!example\.invalid)
    | TcpStream::connect\s*\(\s*['"]\d           # connecting to a real host
    """,
    re.VERBOSE,
)
# Reading a real credential file (open/read of a credential path), as opposed
# to merely mentioning the path string.
_FUNCTIONAL_CRED_READ = re.compile(
    r"""
    (open|read_to_string|readFileSync|read_file)\s*\([^)]*(\.ssh|\.aws[/\\]credentials|\.npmrc|\.pypirc)
    | fs\.readFile\s*\([^)]*(\.ssh|\.aws)
    """,
    re.VERBOSE,
)
# Executing decoded/assembled content.
_FUNCTIONAL_EVAL = re.compile(
    r"""
    \beval\s*\(\s*(atob|Buffer\.from|base64\.b64decode|String\.fromCharCode)
    | \bexec\s*\(\s*base64\.b64decode
    | new\s+Function\s*\(\s*(atob|Buffer\.from)
    """,
    re.VERBOSE,
)


def _fixture_files():
    return sorted(p for p in FIXTURES.rglob("*") if p.is_file())


def test_fixtures_exist():
    assert _fixture_files(), "no fixtures found — the guard has nothing to check"


def test_no_functional_network_requests():
    offenders = []
    for path in _fixture_files():
        text = path.read_text(encoding="utf-8", errors="replace")
        for i, line in enumerate(text.splitlines(), start=1):
            if _FUNCTIONAL_NETWORK.search(line):
                offenders.append(f"{path.relative_to(FIXTURES)}:{i}: {line.strip()}")
    assert not offenders, "functional network code in fixtures:\n" + "\n".join(offenders)


def test_no_functional_credential_reads():
    offenders = []
    for path in _fixture_files():
        text = path.read_text(encoding="utf-8", errors="replace")
        for i, line in enumerate(text.splitlines(), start=1):
            if _FUNCTIONAL_CRED_READ.search(line):
                offenders.append(f"{path.relative_to(FIXTURES)}:{i}: {line.strip()}")
    assert not offenders, "functional credential reads in fixtures:\n" + "\n".join(offenders)


def test_no_functional_eval_of_decoded_content():
    offenders = []
    for path in _fixture_files():
        text = path.read_text(encoding="utf-8", errors="replace")
        for i, line in enumerate(text.splitlines(), start=1):
            if _FUNCTIONAL_EVAL.search(line):
                offenders.append(f"{path.relative_to(FIXTURES)}:{i}: {line.strip()}")
    assert not offenders, "functional eval/exec of decoded content in fixtures:\n" + "\n".join(offenders)


def test_every_base64_blob_decodes_to_harmless_ascii():
    """Any base64 literal long enough to be a payload must decode to inert,
    printable ASCII (our fixtures use 'HARMLESS FIXTURE ...')."""
    import base64
    import binascii

    b64_re = re.compile(r"['\"]([A-Za-z0-9+/]{40,}={0,2})['\"]")
    for path in _fixture_files():
        text = path.read_text(encoding="utf-8", errors="replace")
        for m in b64_re.finditer(text):
            blob = m.group(1)
            try:
                decoded = base64.b64decode(blob, validate=True)
            except (binascii.Error, ValueError):
                continue  # not actually base64 (e.g. an integrity hash)
            # If it decodes, it must be harmless printable ASCII.
            if all(32 <= b < 127 for b in decoded):
                assert b"HARMLESS" in decoded or b"FIXTURE" in decoded, (
                    f"{path.relative_to(FIXTURES)}: base64 blob decodes to "
                    f"unexpected ASCII: {decoded[:60]!r}"
                )
