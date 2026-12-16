"""Judge a package name before installing it: `stowscan check`.

Made for the moment a name comes from memory, a chat, or an AI assistant.
Models invent plausible names, and attackers register the ones they invent, so
"nobody has heard of this package" is an answer worth giving on its own.
"""

from __future__ import annotations

from dataclasses import dataclass

from stowscan.core.corpus import Corpus
from stowscan.core.intel import Intel
from stowscan.core.models import Confidence
from stowscan.rules.typosquat import _KIND_TEXT, _grade, closest

MALICIOUS = "malicious"
SUSPICIOUS = "suspicious"
UNKNOWN = "unknown"
KNOWN = "known"


@dataclass(frozen=True)
class Verdict:
    name: str
    version: str
    ecosystem: str
    status: str
    detail: str
    similar_to: str = ""


def split_spec(spec: str) -> tuple[str, str]:
    """'name', 'name@1.0', '@scope/name@1.0' or 'name==1.0' -> (name, version)."""
    if "==" in spec:
        name, _, version = spec.partition("==")
        return name, version
    at = spec.find("@", 1)
    return (spec, "") if at == -1 else (spec[:at], spec[at + 1 :])


def check_package(spec: str, ecosystem: str, corpus: Corpus, intel: Intel) -> Verdict:
    name, version = split_spec(spec.strip())

    def verdict(status: str, detail: str, similar: str = "") -> Verdict:
        return Verdict(name, version, ecosystem, status, detail, similar)

    bad = intel.lookup(name, ecosystem, corpus)
    if bad is not None and (not bad or version in bad):
        return verdict(MALICIOUS, "listed in a public malicious-package dataset. Do not install it.")
    note = ""
    if bad:
        note = f" Avoid the compromised release(s): {', '.join(sorted(bad)[:5])}."

    if corpus.is_known(name, ecosystem):
        return verdict(KNOWN, f"a widely used package.{note}")
    prefix = next((p for p in corpus.internal_prefixes if name.lower().startswith(p)), "")
    if prefix:
        return verdict(
            SUSPICIOUS, f"matches your internal prefix '{prefix}'. Install it only from your private registry."
        )
    match = closest(name, ecosystem, corpus)
    if match:
        known, kind = match
        confidence, _ = _grade(kind, corpus.is_top_tier(known, ecosystem))
        if confidence >= Confidence.MEDIUM:
            return verdict(SUSPICIOUS, f"{_KIND_TEXT[kind]} away from '{known}'. Did you mean that?{note}", known)
        return verdict(UNKNOWN, f"not widely used, and its name resembles '{known}'.{note}", known)
    if corpus.owner_is_known(name, ecosystem):
        return verdict(KNOWN, f"published by the owner of other widely used packages.{note}")
    return verdict(
        UNKNOWN,
        "not among the widely used packages. If an AI assistant suggested it, "
        f"confirm it exists and is the one you want.{note}",
    )
