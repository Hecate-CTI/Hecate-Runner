"""Deterministic indicator-sweep drafts for narrative-free CTI.

A daily feed dump (ThreatFox, Maltrail) is a list of indicators and nothing
else. It supports exactly one hunt -- "do any of these appear in our
telemetry?" -- and no behavioral hypothesis at all: it names no delivery
mechanism, no actor, no malware family and no technique.

Putting that through the hypothesis-generator was a category error, and the
model filled the gap the only way it could. Observed in live drafts from
feeds containing nothing but domains and IPs: "phishing emails" invented as
the delivery vector (H-0009), "anomalous account logins and process
creations" (H-0012), "stolen credentials ... lateral movement" plus an
unsupported T1091 Replication Through Removable Media (H-0023).

So this module builds the hypothesis directly from the indicator inventory
the CTI blurb already states, without research or hypothesis-generation
calls. Optional Sigma generation still runs later and is constrained to the
listed indicators.
"""

from __future__ import annotations

import re
from collections import Counter
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Any

from hecate_runner.hecate_client import HypothesisResult

if TYPE_CHECKING:
    from hecate_runner.cti import CTIItem

# The inventory line each provider emits: MISP's `_event_to_blurb` writes
# "Attributes (245 total): domain (146), ip-dst|port (78), url (21)" and
# OTX's `_pulse_to_blurb` writes "Indicators (22 total): domain (21),
# hostname (1)". Both are machine-generated from real attribute counts, so
# parsing them is reading the provider's own inventory rather than guessing
# at free text.
_INVENTORY_RE = re.compile(r"^(?:Attributes|Indicators) \(\d+ total\):\s*(.+)$", re.MULTILINE)
_TYPE_COUNT_RE = re.compile(r"([A-Za-z0-9_|\-]+)\s*\((\d+)\)")

# Indicator type -> (telemetry to search, what a match looks like). Keys are
# lowercased; MISP and OTX spell the same concept differently ("ip-dst" vs
# "IPv4"), so both spellings map to the same entry.
_TELEMETRY_BY_TYPE: dict[str, tuple[str, str]] = {
    "domain": ("DNS query logs", "DNS resolution of a listed domain"),
    "hostname": ("DNS query logs", "DNS resolution of a listed hostname"),
    "url": ("Web proxy / HTTP logs", "HTTP request to a listed URL"),
    "ip-dst": ("Network flow / firewall logs", "Outbound connection to a listed IP"),
    "ip-src": ("Network flow / firewall logs", "Inbound connection from a listed IP"),
    "ip-dst|port": ("Network flow / firewall logs", "Outbound connection to a listed IP:port"),
    "ip-src|port": ("Network flow / firewall logs", "Inbound connection from a listed IP:port"),
    "ipv4": ("Network flow / firewall logs", "Connection to a listed IPv4 address"),
    "ipv6": ("Network flow / firewall logs", "Connection to a listed IPv6 address"),
    "md5": ("Endpoint/EDR file and process telemetry", "Presence of a file matching a listed MD5"),
    "sha1": (
        "Endpoint/EDR file and process telemetry",
        "Presence of a file matching a listed SHA1",
    ),
    "sha256": (
        "Endpoint/EDR file and process telemetry",
        "Presence of a file matching a listed SHA256",
    ),
    "filename": (
        "Endpoint/EDR file and process telemetry",
        "Presence of a file with a listed name",
    ),
    "filehash-md5": (
        "Endpoint/EDR file and process telemetry",
        "Presence of a file matching a listed MD5",
    ),
    "filehash-sha1": (
        "Endpoint/EDR file and process telemetry",
        "Presence of a file matching a listed SHA1",
    ),
    "filehash-sha256": (
        "Endpoint/EDR file and process telemetry",
        "Presence of a file matching a listed SHA256",
    ),
    "email": ("Mail gateway logs", "Mail from or to a listed address"),
    "email-src": ("Mail gateway logs", "Mail from a listed sender address"),
}


def parse_indicator_inventory(cti_content: str) -> dict[str, int]:
    """Return {indicator_type: count} from the CTI blurb's inventory line.

    Empty dict when there is no such line -- which is the signal that this
    CTI is *not* a recognisable feed dump, whatever else it may be. Callers
    must treat that as "don't build a sweep draft" rather than "build one
    with no indicators": an empty result means we could not confirm the
    shape of the source, not that the source is empty.
    """
    match = _INVENTORY_RE.search(cti_content)
    if not match:
        return {}

    inventory: dict[str, int] = {}
    for type_name, count in _TYPE_COUNT_RE.findall(match.group(1)):
        key = type_name.lower()
        # Same concept can appear twice under different spellings; sum them
        # rather than letting the later one silently win.
        inventory[key] = inventory.get(key, 0) + int(count)
    return inventory


def _source_label(cti_content: str, title: str | None) -> str:
    """Human-readable name for the feed/event the indicators came from."""
    if title and title.strip():
        return title.strip()
    first_line = cti_content.strip().splitlines()[0] if cti_content.strip() else ""
    # Blurbs open with "MISP Event: <info>" / "OTX Pulse: <name>".
    if ":" in first_line:
        return first_line.split(":", 1)[1].strip() or first_line.strip()
    return first_line.strip() or "the source feed"


def build_indicator_sweep(
    cti_content: str,
    title: str | None = None,
    *,
    inventory: dict[str, int] | None = None,
) -> HypothesisResult:
    """Build a hunt draft for a narrative-free indicator dump, without an LLM.

    Every field is derived from the indicator types the CTI blurb itself
    reports, so the draft cannot claim more than the source does. In
    particular `techniques` stays empty: an indicator list evidences no
    ATT&CK technique, and an empty list is now rendered as an explicit gap
    for the reviewer rather than a "TXXXX" placeholder.
    """
    if inventory is None:
        inventory = parse_indicator_inventory(cti_content)
    source = _source_label(cti_content, title)

    telemetry: list[str] = []
    observables: list[str] = []
    for type_name in sorted(inventory):
        mapped = _TELEMETRY_BY_TYPE.get(type_name)
        if mapped is None:
            # An unmapped type is still worth stating -- the reviewer can see
            # what came in and route it -- but it contributes no invented
            # telemetry source.
            observables.append(
                f"Presence of a listed {type_name} indicator ({inventory[type_name]} in feed)"
            )
            continue
        source_name, observable = mapped
        if source_name not in telemetry:
            telemetry.append(source_name)
        observables.append(f"{observable} ({inventory[type_name]} in feed)")

    total = sum(inventory.values())
    counts = ", ".join(f"{type_name} ({inventory[type_name]})" for type_name in sorted(inventory))

    hypothesis = f"Indicators published in {source} appear in environment telemetry."
    justification = (
        f"{source} published {total} indicator(s) ({counts}). This draft is an "
        "indicator sweep: it tests only whether those indicators appear in our "
        "own telemetry. The source carries no narrative describing how they were "
        "used, so it supports no hypothesis about adversary behavior, tooling or "
        "technique -- a reviewer wanting one should start from a source that "
        "describes the activity."
    )
    has_file_hash = any("hash" in kind or kind in {"md5", "sha1", "sha256"} for kind in inventory)
    has_network_ioc = any(
        kind
        in {
            "domain",
            "hostname",
            "url",
            "ip-dst",
            "ip-src",
            "ip-dst|port",
            "ip-src|port",
            "ipv4",
            "ipv6",
        }
        for kind in inventory
    )
    has_email = any(kind.startswith("email") for kind in inventory)
    false_positives: list[str] = []
    if has_file_hash:
        false_positives.extend(
            [
                "A legitimate or internally built file has the same listed hash",
                "Security tooling or sandbox analysis records the sample during scanning or quarantine",
            ]
        )
    if has_network_ioc:
        false_positives.extend(
            [
                "Legitimate software or services contact a listed network indicator",
                "Stale or recycled infrastructure now serves benign content",
            ]
        )
    if has_email:
        false_positives.append("Legitimate mail activity involves a listed email address")
    if not false_positives:
        false_positives.append("A benign event contains or references a listed indicator")

    result = HypothesisResult(
        hypothesis=hypothesis,
        justification=justification,
        # Intentionally empty: an indicator list evidences no ATT&CK technique.
        techniques=[],
        data_sources=telemetry,
        observables=observables,
        false_positives=false_positives,
        actor="",
        behavior=f"Presence of listed indicators from {source} in environment telemetry",
        location="",
        evidence=", ".join(telemetry),
        # A feed dump is genuine threat intel, so this stays True -- it is not
        # the vendor-marketing case `is_threat_report` exists to flag.
        is_threat_report=True,
        is_indicator_only=True,
    )
    inventory_line = next(
        (
            line.strip()
            for line in cti_content.splitlines()
            if re.match(r"^(?:Attributes|Indicators) \(\d+ total\):", line.strip())
        ),
        "",
    )
    if inventory_line:
        cited_claims = [
            ("hypothesis", hypothesis),
            ("justification", justification),
            ("behavior", result.behavior),
            ("evidence", result.evidence),
        ]
        cited_claims.extend(("observables", value) for value in result.observables)
        result.evidence_citations = [
            {"field": field, "claim": claim, "quote": inventory_line}
            for field, claim in cited_claims
            if claim
        ]
    return result


_ATTACK_ID_RE = re.compile(r"^T\d{4}(?:\.\d{3})?$")

_TAG_PLATFORMS: tuple[tuple[str, frozenset[str]], ...] = (
    (
        "Windows",
        frozenset(
            {
                "pe32",
                "pe64",
                "win32",
                "win64",
                "windows",
                "exe",
                "dll",
                "msi",
                "ps1",
                "powershell",
                "batch",
                "vbs",
                "nsis",
                "inno",
                "dotnet",
                ".net",
            }
        ),
    ),
    (
        "Linux",
        frozenset({"elf", "linux", "rpm", "deb", "bash", "sh"}),
    ),
    (
        "macOS",
        frozenset({"macho", "macos", "osx", "dmg", "pkg", "plist"}),
    ),
)

_CANONICAL_OS = {"windows": "Windows", "linux": "Linux", "macos": "macOS"}


@dataclass(frozen=True)
class VTBehaviorPivot:
    """Behavioral pivot signals extracted from VirusTotal sandbox behavior graphs."""

    techniques: list[str]
    platforms: list[str]
    tactics: list[str]
    data_sources: list[str]
    observables: list[str]
    technique_facts: dict[str, Any]
    context_text: str


def _infer_platforms_from_tags(tags: Iterable[str]) -> list[str]:
    lowered = {str(tag).strip().lower() for tag in tags if str(tag).strip()}
    found: list[str] = []
    for platform, markers in _TAG_PLATFORMS:
        if lowered & markers:
            found.append(platform)
    return found


def vt_behavior_pivot(
    item: CTIItem,
    *,
    indicator_types: Iterable[str] = (),
    lookup_fn: Callable[[str], Any] | None = None,
) -> VTBehaviorPivot | None:
    """Promote behavioral Sigma context from VT sandbox graphs on indicator dumps.

    When an indicator feed item (for example, a MalwareBazaar or ThreatFox hash)
    yields VirusTotal sandbox behavior graphs containing ATT&CK techniques,
    capability tags, contacted C2 infrastructure, or dropped filenames, build a
    scoped behavioral context for Sigma rule synthesis without mutating the
    CTI item's source-asserted metadata.
    """
    raw_graphs = item.metadata.get("vt_behavior_graphs") or []
    if not isinstance(raw_graphs, list) or not raw_graphs:
        return None

    techniques: list[str] = []
    tags: list[str] = []
    contacted_ips: list[str] = []
    contacted_domains: list[str] = []
    dropped_names: list[str] = []

    def _add_unique(bucket: list[str], value: str, cap: int) -> None:
        clean = value.strip()
        if clean and clean not in bucket and len(bucket) < cap:
            bucket.append(clean)

    for entry in raw_graphs:
        if not isinstance(entry, dict):
            continue
        graph = entry.get("graph") if isinstance(entry.get("graph"), dict) else entry
        if not isinstance(graph, dict):
            continue

        for raw_tech in graph.get("mitre_techniques") or []:
            tid = (
                str(raw_tech.get("id", "")).strip().upper()
                if isinstance(raw_tech, dict)
                else str(raw_tech).strip().upper()
            )
            if _ATTACK_ID_RE.match(tid):
                _add_unique(techniques, tid, 12)

        for raw_tag in graph.get("tags") or []:
            _add_unique(tags, str(raw_tag), 16)
        for raw_ip in graph.get("contacted_ips") or []:
            _add_unique(contacted_ips, str(raw_ip), 8)
        for raw_domain in graph.get("contacted_domains") or []:
            _add_unique(contacted_domains, str(raw_domain), 8)
        for raw_path in graph.get("dropped_files") or []:
            name = Path(str(raw_path).replace("\\", "/")).name
            _add_unique(dropped_names, name, 6)

    if not (techniques or tags or contacted_ips or contacted_domains or dropped_names):
        return None

    platforms = _infer_platforms_from_tags(tags)
    tactics: list[str] = []
    technique_facts: dict[str, Any] = {}
    attack_os_counts: Counter[str] = Counter()

    from hecate_agent.core.grounding import TechniqueFact

    technique_names: dict[str, str] = {}
    canonical_techniques: list[str] = []
    if lookup_fn is not None:
        for tid in techniques:
            canonical_tid = tid
            try:
                meta = lookup_fn(tid)
            except Exception:
                meta = None
            if meta is None or (
                not getattr(meta, "found", True)
                and not (
                    getattr(meta, "tactics", None)
                    or getattr(meta, "platforms", None)
                    or getattr(meta, "name", None)
                )
            ):
                _add_unique(canonical_techniques, canonical_tid, 12)
                continue
            resolved_id = str(getattr(meta, "technique_id", "") or "").strip().upper()
            if (
                getattr(meta, "superseded_from", "")
                and resolved_id
                and _ATTACK_ID_RE.match(resolved_id)
            ):
                canonical_tid = resolved_id
            _add_unique(canonical_techniques, canonical_tid, 12)
            names = tuple(
                n for n in (getattr(meta, "name", ""), getattr(meta, "parent_name", "")) if n
            )
            if names:
                technique_names[canonical_tid] = names[0]
            canon_platforms = tuple(
                _CANONICAL_OS[str(plat).strip().lower()]
                for plat in (getattr(meta, "platforms", ()) or ())
                if str(plat).strip().lower() in _CANONICAL_OS
            )
            technique_facts[canonical_tid] = TechniqueFact(
                valid=bool(getattr(meta, "found", True)),
                superseded_by=(
                    getattr(meta, "superseded_from", "") and getattr(meta, "technique_id", "")
                )
                or "",
                names=names,
                platforms=canon_platforms,
            )
            for tactic in getattr(meta, "tactics", ()) or ():
                if tactic and tactic not in tactics:
                    tactics.append(tactic)
            for canon in canon_platforms:
                attack_os_counts[canon] += 1
        techniques = canonical_techniques

    if not platforms and attack_os_counts and technique_facts:
        top_two = attack_os_counts.most_common(2)
        top_os, top_count = top_two[0]
        resolved_count = len(technique_facts)
        if top_count == resolved_count and (len(top_two) == 1 or top_two[1][1] < top_count):
            platforms = [top_os]

    from hecate_runner.orchestrator_derivations import (
        derive_data_sources,
        platform_consistent_data_sources,
    )

    data_sources = derive_data_sources(techniques, list(indicator_types))
    if platforms:
        data_sources = platform_consistent_data_sources(data_sources, platforms)

    observables: list[str] = []
    for value in [*contacted_ips[:5], *contacted_domains[:5], *dropped_names[:4], *tags[:6]]:
        _add_unique(observables, value, 16)

    lines = ["### VirusTotal Behavioral Pivot (Sandbox Execution Context)"]
    if techniques:
        formatted = []
        for tid in techniques:
            name = technique_names.get(tid, "")
            formatted.append(f"{tid} ({name})" if name else tid)
        lines.append(f"- Sandbox ATT&CK Techniques: {', '.join(formatted)}")
    if platforms:
        lines.append(f"- Inferred Platforms: {', '.join(platforms)}")
    if tags:
        lines.append(f"- Capability Tags: {', '.join(tags)}")
    if contacted_ips:
        lines.append(f"- Sandbox-Contacted IPs: {', '.join(contacted_ips)}")
    if contacted_domains:
        lines.append(f"- Sandbox-Resolved Domains: {', '.join(contacted_domains)}")
    if dropped_names:
        lines.append(f"- Sandbox Dropped Files: {', '.join(dropped_names)}")

    return VTBehaviorPivot(
        techniques=techniques,
        platforms=platforms,
        tactics=tactics,
        data_sources=data_sources,
        observables=observables,
        technique_facts=technique_facts,
        context_text="\n".join(lines),
    )
