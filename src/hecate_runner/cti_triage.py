"""Decide whether a CTI item is worth drafting a hunt from, without discarding it.

Three of the first fifteen drafts came from source material that is not threat
intelligence: a conference recap, a weekly news roundup, and a vendor post
about agentic SOCs. The empty case -- a blurb that is nothing but its own
metadata -- is handled in ``orchestrator.is_actionable``. This module covers
the harder one: an item that *has* prose, but whose prose is commentary, or a
topic essay that names no intrusion, procedure, or indicator.

**Why this parks rather than skips.** The two failure directions cost wildly
different amounts. A junk draft costs one review slot and is visible. A
wrongly-dropped item is gone: the cursor advances, nothing is logged as a
loss, and no one learns that a real campaign writeup was discarded. So the
gate never consumes anything -- a parked item is written to
``<cti_queue>/parked/`` in full and can be listed and restored.

That asymmetry is also why the rules below are deliberately narrow and
deterministic rather than clever. A model was measured on this exact task
first: 8/8 on hand-picked examples, then on 36 uncurated live entries it
parked 27, including "From Bing Search to Ransomware: Bumblebee and AdaptixC2
Delivery", "Cat's Got Your Files: Lynx Ransomware", and the BengalSEO writeup
that became H-0616 -- three unambiguous pieces of intelligence from the
highest-signal feed subscribed to. It also gave three different answers to
three entries of one monthly series. Recoverability makes such a gate
survivable, but it does not make it good, so it is not the gate used here.
"""

from __future__ import annotations

import contextlib
import re
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlsplit

from hecate_runner.cti import CTIItem


@dataclass
class TriageVerdict:
    """Whether to park an item, and the reason a reviewer will read."""

    park: bool
    reason: str = ""


#: Publisher-declared categories that mark a post as commentary. Only
#: unambiguous ones: a category naming a recurring non-technical series, or
#: corporate/product content. Deliberately absent are plausible-looking but
#: mixed categories -- "Insights" covers Red Canary's monthly threat
#: intelligence summaries, "Security Operations" and "AI" cover real research.
_COMMENTARY_CATEGORIES = frozenset(
    {
        "the good, the bad and the ugly",
        "threat source newsletter",
        "company",
        "company news",
        "life at",
        "tool talk",
        "product",
        "product updates",
        "partners",
        "events",
        "careers",
    }
)

_TITLE_PREFIX_RE = re.compile(
    r"^(?:Cloud Threat Intel|RSS|OTX Pulse|MISP Event)\s*:\s*",
    re.IGNORECASE,
)

#: Title shapes for the feeds that declare no categories at all (Huntress and
#: SANS among those subscribed). Each requires a recurring-series or
#: explainer shape, not merely a topic word, so a real advisory that happens
#: to mention a conference is not caught.
_COMMENTARY_TITLE_PATTERNS = (
    re.compile(r"^the good, the bad and the ugly\b", re.IGNORECASE),
    re.compile(r"\bweek\s+\d{1,2}\s*\(20\d\d\)", re.IGNORECASE),
    re.compile(
        r"\b(?:black hat|def ?con|rsa conference|hacker summer camp)\b.{0,40}"
        r"\b(?:standouts?|recap|highlights?|takeaways?|what we learned)\b",
        re.IGNORECASE,
    ),
    re.compile(
        r"\b(?:at\s+(?:aws\s+)?re:invent|at\s+(?:microsoft\s+ignite|google\s+cloud\s+next|kubecon|rsac))\b"
        r".{0,40}\b(?:session|booth|join\s+us|recap|highlights?|standouts?|panel|keynote)\b"
        r"|\b(?:wiz|crowdstrike|palo\s+alto|sentinelone|datadog|aws)\s+at\s+(?:aws\s+)?re:invent\b",
        re.IGNORECASE,
    ),
    re.compile(
        r"^\d{1,2}\s+\w+.{0,30}\b(?:standouts?|takeaways?|predictions?|trends)\b", re.IGNORECASE
    ),
    re.compile(r"^what is\b|^how to choose\b|\bbuyer'?s guide\b", re.IGNORECASE),
    re.compile(
        r"\b(?:whitepaper|e-?book|webinar|infographic|datasheet|case study)\b", re.IGNORECASE
    ),
    re.compile(
        r"\b(?:announcing|introducing|what's new in|product release|feature spotlight)\b",
        re.IGNORECASE,
    ),
    re.compile(
        r"\b(?:generally available|now available|ga announcement|product launch|"
        r"(?:now\s+in|enters?|entering|announcing)\s+(?:public|private|gated)\s+preview|"
        r"early\s+access\s+program)\b",
        re.IGNORECASE,
    ),
    re.compile(
        r"\b(?:joins?|welcoming|acquisition\s+of|acquires|partnering\s+with|strategic\s+partnership)\b"
        r".{0,50}\b(?:platform|portfolio|ecosystem|customers|cloud)\b",
        re.IGNORECASE,
    ),
    re.compile(
        r"\bhow\s+\w+\s+(?:secures?|protects?|empowers?|unifies?|accelerates?)\b"
        r"|\bclosing\s+the\s+\w+\s+(?:loop|gap)\b",
        re.IGNORECASE,
    ),
    re.compile(
        r"\b(?:best practices for|top \d+ (?:tips|ways|strategies)|security checklist)\b",
        re.IGNORECASE,
    ),
    re.compile(
        r"\bhow to get more from your\b.{0,40}\b(?:security|investments?|tools?|siem|soc|edr)\b"
        r"|\bmaximizing?\s+(?:your\s+)?(?:security\s+)?(?:roi|investments?)\b"
        r"|\b(?:roi|return on investment)\b.{0,40}\b(?:threat intel|security|soc|siem|edr)\b",
        re.IGNORECASE,
    ),
    re.compile(
        r"\bcelebrat(?:es?|ing)\b.{0,50}\b(?:recognition|awards?|milestone|ranking)\b"
        r"|\bnamed\s+(?:a\s+)?(?:leader|challenger|visionary|winner|finalist)\b.{0,30}\b(?:in|by|for|at)\b"
        r"|\b(?:g2|gartner|forrester|idc|sc\s+awards?|cybersecurity\s+excellence)\b"
        r".{0,40}\b(?:recognition|magic\s+quadrant|wave|badges?|honors?)\b"
        r"|\b(?:wins?|won|receives?|earns?|honored\s+with)\b.{0,35}\bawards?\b",
        re.IGNORECASE,
    ),
    re.compile(
        r"\b(?:state of (?:cloud|application|ai|container|cyber) security|"
        r"threat landscape report|year in review|predictions for 20\d\d|what we're reading)\b|"
        r"\b(?:\d{4}\s+)?cyber\s+threat\s+landscape\b.{0,40}\b(?:trends|insights|report|review)\b",
        re.IGNORECASE,
    ),
    re.compile(
        r"\b(?:in the ai era|ai-driven security|embracing ai|transforming security|"
        r"secure ai with|from detection to prevention)\b",
        re.IGNORECASE,
    ),
    re.compile(r"^(?:overview of|introduction to|understanding the basics of)\b", re.IGNORECASE),
    re.compile(
        r"\b(?:workstation sensor|green agent|agentic endpoint)\b.{0,40}"
        r"\b(?:enter(?:s|ing)?|available|remediate|securing)\b|"
        r"\b(?:preventing|blocking|stopping)\b.{0,80}\bwith\s+the\s+\w+\s+(?:runtime\s+)?sensor\b",
        re.IGNORECASE,
    ),
)

# Narrow reference shapes, not a general ban on conference or resilience
# topics: an actual intrusion or CVE in the same item must still pass triage.
_REFERENCE_TITLE_RE = re.compile(
    r"\b(?:re:invent|microsoft ignite|google cloud next)\b.{0,80}"
    r"\b(?:announcements?|highlights?|recap|takeaways?)\b"
    r"|\b(?:announcements?|highlights?|recap|takeaways?)\b.{0,80}"
    r"\b(?:re:invent|microsoft ignite|google cloud next)\b"
    r"|\bcyber resilience playbook\b",
    re.IGNORECASE,
)
_OBSERVED_ATTACK_RE = re.compile(
    r"\b(?:attackers?|adversar(?:y|ies)|threat actors?|campaign|malware)\b.{0,100}"
    r"\b(?:exploit(?:ed|ing)?|compromis(?:ed|ing)|deploy(?:ed|ing)|"
    r"deliver(?:ed|ing)|infect(?:ed|ing)|stole|steal(?:ing)?|abused|hijack(?:ed|ing))\b",
    re.IGNORECASE | re.DOTALL,
)

# A paragraph of prose with none of these is a topic, not an intrusion. Short
# blurbs are left alone: a title like "Lynx Ransomware" often arrives with
# almost no body, and absence of text is not evidence of absence of a threat.
_MIN_TOPIC_WORDS = 40
_TECHNIQUE_RE = re.compile(r"\bT\d{4}(?:\.\d{3})?\b")
_CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)
_HASH_RE = re.compile(r"\b[a-fA-F0-9]{32,64}\b")
_PATH_RE = re.compile(
    r"(?i)(?:[A-Za-z]:\\(?:[^\\\s]+\\){1,}|/(?:usr|bin|etc|opt|tmp|var|home|proc)/)"
)
_COMMAND_RE = re.compile(
    r"(?i)\b(?:powershell(?:\.exe)?|pwsh|cmd\.exe|rundll32|regsvr32|certutil|"
    r"bitsadmin|wmic|schtasks|msiexec|bash\s+-[cC]|wget|curl)\b"
)
_URL_RE = re.compile(r"https?://\S+")
_ACTOR_RE = re.compile(r"\b(?:APT|FIN|UNC|TA|DEV)\d{2,4}\b")
_C2_NAME_RE = re.compile(r"\b[A-Z][A-Za-z0-9]+C2\b")
_FAMILY_RE = re.compile(
    r"\b([A-Z][A-Za-z0-9]{2,})\s+(?:Ransomware|Stealer|Loader|Backdoor|Wiper|Botnet|Locker)\b"
)
_MALWARE_TERMS_RE = re.compile(
    r"\b(?:RAT|Trojan|Backdoor|Loader|Stealer|Ransomware|Rootkit|Botnet|Keylogger)\b",
    re.IGNORECASE,
)
_EXECUTABLE_RE = re.compile(
    r"\b[A-Za-z0-9_.-]+\.(?:exe|dll|elf|so|bin|bat|vbs|ps1|py|sh)\b",
    re.IGNORECASE,
)
_FAMILY_STOPWORDS = frozenset(
    {"the", "this", "that", "how", "why", "our", "new", "top", "for", "and", "with", "from", "your"}
)

_LEGACY_PLATFORM_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"\b(?:lotus\s+notes|lotus\s+domino|domino\s+r[5-9])\b", re.IGNORECASE),
    re.compile(
        r"\b(?:windows\s+(?:95|98|me|nt(?:\s+4\.0)?|2000|xp|server\s+2003))\b", re.IGNORECASE
    ),
    re.compile(r"\b(?:adobe\s+flash(?:\s+player)?|macromedia\s+flash)\b", re.IGNORECASE),
    re.compile(r"\b(?:silverlight|macromedia\s+shockwave)\b", re.IGNORECASE),
    re.compile(r"\b(?:internet\s+explorer\s+[5-8]|ie[5-8]\b)\b", re.IGNORECASE),
)

_MODERN_PLATFORM_INDICATORS = re.compile(
    r"\b(?:kubernetes|k8s|docker|container|aws|gcp|azure|linux|ubuntu|debian|macos|darwin|windows\s+(?:10|11|server\s+201[69]|server\s+202[25]))\b",
    re.IGNORECASE,
)


def extract_cves_from_item(item: CTIItem) -> set[str]:
    """Extract all CVE identifiers from item metadata, title, and body."""
    cves: set[str] = set()
    indicators = item.metadata.get("indicators") or {}
    if isinstance(indicators, dict):
        for c in indicators.get("cve", []):
            if isinstance(c, str) and c.strip():
                cves.add(c.strip().upper())
    for key in ("cve_id", "cve"):
        val = item.metadata.get(key)
        if isinstance(val, str) and val.strip():
            cves.add(val.strip().upper())
        elif isinstance(val, list):
            for v in val:
                if isinstance(v, str) and v.strip():
                    cves.add(v.strip().upper())
    for c in item.metadata.get("cves") or []:
        if isinstance(c, str) and c.strip():
            cves.add(c.strip().upper())

    blob = f"{item.title or ''}\n{item.content or ''}"
    for m in _CVE_RE.finditer(blob):
        cves.add(m.group(0).upper())
    return cves


def extract_cve_years(cves: set[str]) -> set[int]:
    """Extract 4-digit publication years from CVE strings."""
    years: set[int] = set()
    for c in cves:
        m = re.match(r"CVE-(\d{4})-", c, re.IGNORECASE)
        if m:
            with contextlib.suppress(ValueError):
                years.add(int(m.group(1)))
    return years


def _has_indicators(item: CTIItem) -> bool:
    indicators = item.metadata.get("indicators") or {}
    if isinstance(indicators, dict):
        return any(bool(values) for values in indicators.values())
    return bool(indicators)


def _has_non_cve_indicators(item: CTIItem) -> bool:
    indicators = item.metadata.get("indicators") or {}
    if not isinstance(indicators, dict):
        return bool(indicators)
    return any(
        bool(values) and str(key).strip().lower() not in {"cve", "cves", "cve_id"}
        for key, values in indicators.items()
    )


_KEV_CATALOG_ADDITION_RE = re.compile(
    r"^(?:CISA\s+)?Adds\b.{0,80}\bKnown Exploited Vulnerabilit(?:y|ies)\b",
    re.IGNORECASE,
)
_ACTIVE_EXPLOITATION_RE = re.compile(
    r"\b(?:actively\s+exploited|exploited\s+in\s+the\s+wild|in-the-wild\s+exploitation|"
    r"post-exploitation|lateral\s+movement|persistence|webshell|reverse\s+shell)\b",
    re.IGNORECASE,
)
_CISA_ICS_ADVISORY_URL_RE = re.compile(
    r"cisa\.gov/news-events/ics-(?:medical-)?advisories/",
    re.IGNORECASE,
)
_CISA_BOD_BOILERPLATE_RE = re.compile(
    r"[^.!?\n]*\b(?:Binding Operational Directive|BOD\s+\d{2}-\d{2})\b[^.!?\n]*[.!?]?",
    re.IGNORECASE,
)


def _is_vendor_vulnerability_bulletin(item: CTIItem) -> bool:
    urls = " ".join(
        str(val or "")
        for val in (
            item.source_url,
            item.metadata.get("feed_url"),
            item.metadata.get("link"),
        )
    ).lower()
    if "aws.amazon.com/security/security-bulletins" in urls:
        return True
    return "aws.amazon.com/security/security-bulletins" in (item.content or "").lower()


def _is_out_of_scope_cisa_ics_advisory(item: CTIItem) -> bool:
    if item.metadata.get("is_ics") or str(item.source or "").strip().lower() == "cisa_ics":
        return False
    return any(
        _CISA_ICS_ADVISORY_URL_RE.search(str(val or ""))
        for val in (item.source_url, item.metadata.get("link"), item.metadata.get("feed_url"))
    )


def _bulletin_lacks_adversary_behavior(
    item: CTIItem, *, check_active_exploitation: bool = True
) -> bool:
    if _has_non_cve_indicators(item):
        return False
    if item.metadata.get("iam_actions") or item.metadata.get("k8s_terms"):
        return False
    body = _CISA_BOD_BOILERPLATE_RE.sub("", _scannable_prose_body(item))
    title = _TITLE_PREFIX_RE.sub("", (item.title or "").strip())
    blob = f"{title}\n{body}"
    return not (
        _OBSERVED_ATTACK_RE.search(blob)
        or (check_active_exploitation and _ACTIVE_EXPLOITATION_RE.search(blob))
        or _TECHNIQUE_RE.search(blob)
        or _COMMAND_RE.search(blob)
        or _PATH_RE.search(blob)
        or _MALWARE_TERMS_RE.search(blob)
        or _EXECUTABLE_RE.search(blob)
    )


def _names_an_intrusion(title: str) -> bool:
    if _ACTOR_RE.search(title) or _C2_NAME_RE.search(title):
        return True
    return any(
        match.group(1).lower() not in _FAMILY_STOPWORDS for match in _FAMILY_RE.finditer(title)
    )


_WRAPPER_METADATA_LINE_RE = re.compile(
    r"^(?:Cloud Threat Intelligence|Feed Source|Feed|Source|Link|Tags)\s*:.*$",
    re.IGNORECASE | re.MULTILINE,
)
_EXEC_SUMMARY_PREFIX_RE = re.compile(r"^Executive Summary\s*:\s*", re.IGNORECASE | re.MULTILINE)
_ATTACK_TECHNIQUES_LINE_RE = re.compile(
    r"^MITRE ATT&CK Techniques\s*:.*$",
    re.IGNORECASE | re.MULTILINE,
)


def _uses_synthetic_fallback_technique(item: CTIItem) -> bool:
    """Return True when the only technique tag was cloud_threat's default fallback."""
    if item.metadata.get("synthetic_fallback_technique"):
        return True
    return (
        str(item.source or "").strip().lower() == "cloud_threat"
        and item.metadata.get("evidence_profile") == "cloud_telemetry"
        and not item.metadata.get("cves")
        and not item.metadata.get("iam_actions")
        and not item.metadata.get("k8s_terms")
        and not _has_indicators(item)
        and list(item.metadata.get("techniques") or []) == ["T1078.004"]
    )


def _url_netloc(raw: object) -> str:
    """Return a URL host for comparison, or empty for unparseable input.

    CTI commonly defangs links as ``example[.]com``.  Those strings contain
    brackets which :func:`urllib.parse.urlsplit` treats as an invalid IPv6
    literal, so they must remain ordinary text rather than aborting triage.
    """
    try:
        return urlsplit(str(raw)).netloc.lower()
    except ValueError:
        return ""


def _strip_same_host_urls(text: str, item: CTIItem) -> str:
    """Remove self-referential blog/feed links without hiding third-party C2 URLs."""
    source_hosts = {
        _url_netloc(raw)
        for raw in (item.source_url, item.metadata.get("link"), item.metadata.get("feed_url"))
        if raw
    }
    source_hosts.discard("")
    if not source_hosts:
        return text
    return _URL_RE.sub(
        lambda m: "" if _url_netloc(m.group(0).rstrip(").,;\"'")) in source_hosts else m.group(0),
        text,
    )


def _scannable_prose_body(item: CTIItem) -> str:
    """Strip feed wrapper headers (and synthetic fallback footer) before prose checks."""
    text = item.content or ""
    text = _WRAPPER_METADATA_LINE_RE.sub("", text)
    text = _EXEC_SUMMARY_PREFIX_RE.sub("", text)
    if _uses_synthetic_fallback_technique(item):
        text = _ATTACK_TECHNIQUES_LINE_RE.sub("", text)
    text = _strip_same_host_urls(text, item)
    return text.strip()


def _has_specific_intrusion(item: CTIItem) -> bool:
    """A named intrusion, an exploit procedure, or an indicator list."""
    if _has_indicators(item):
        return True
    body = _CISA_BOD_BOILERPLATE_RE.sub("", _scannable_prose_body(item))
    title = _TITLE_PREFIX_RE.sub("", (item.title or "").strip())
    blob = f"{title}\n{body}"
    if _TECHNIQUE_RE.search(blob) or _CVE_RE.search(blob) or _HASH_RE.search(blob):
        return True
    if _PATH_RE.search(blob) or _COMMAND_RE.search(blob) or _URL_RE.search(blob):
        return True
    if _MALWARE_TERMS_RE.search(blob) or _EXECUTABLE_RE.search(blob):
        return True
    if not _uses_synthetic_fallback_technique(item) and "MITRE ATT&CK Techniques:" in (
        item.content or ""
    ):
        return True
    return _names_an_intrusion(title)


def topic_without_intrusion(item: CTIItem) -> str:
    """Why this prose should be parked, or "" when it is specific enough to draft.

    Runs before research. A recoverable park is cheaper than a cycle spent on
    an essay that has nothing to detect.
    """
    words = re.findall(r"[A-Za-z0-9']+", _scannable_prose_body(item))
    min_words = 20 if _uses_synthetic_fallback_technique(item) else _MIN_TOPIC_WORDS
    if len(words) < min_words or _has_specific_intrusion(item):
        return ""
    return "topic prose names no intrusion, exploit procedure, or indicator"


def _categories(item: CTIItem) -> list[str]:
    raw: Any = item.metadata.get("entry_tags") or []
    return [str(t).strip().lower() for t in raw if str(t).strip()]


def anti_noise_verdict(
    item: CTIItem, *, greynoise_api_key: str | None = None
) -> TriageVerdict | None:
    """Evaluate observable IP indicators against GreyNoise & RIOT anti-noise intelligence.

    Parks items whose IP observables are confirmed benign enterprise services (RIOT)
    or known benign internet scanners (Censys, Shodan, ShadowServer, Qualys).
    For active malicious mass scanners (e.g. Mirai botnet), tags item metadata as
    opportunistic scanner noise without parking.
    """
    import os

    if greynoise_api_key and not os.environ.get("GREYNOISE_API_KEY"):
        os.environ["GREYNOISE_API_KEY"] = greynoise_api_key

    try:
        from hecate_agent.api import extract_greynoise_context
        from hecate_agent.core.provenance import is_valid_ipv4
    except ImportError:
        return None

    # Extract IP observables
    indicators = item.metadata.get("indicators") or {}
    ips: list[str] = []
    if isinstance(indicators, dict):
        for k in ("ipv4", "ips", "ip"):
            raw_vals = indicators.get(k, [])
            vals = raw_vals if isinstance(raw_vals, list) else [raw_vals]
            for val in vals:
                clean_ip = str(val).split(":")[0].strip()
                if clean_ip and is_valid_ipv4(clean_ip) and clean_ip not in ips:
                    ips.append(clean_ip)

    if not ips:
        raw_ip = str(item.metadata.get("ip") or "").split(":")[0].strip()
        if raw_ip and is_valid_ipv4(raw_ip):
            ips.append(raw_ip)

    if not ips and item.content:
        from hecate_runner.correlation import _is_version_context

        for m in re.finditer(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", item.content):
            rip = m.group(0)
            if _is_version_context(item.content, m.start(), m.end()):
                continue
            if is_valid_ipv4(rip) and rip not in ips:
                ips.append(rip)
            if len(ips) >= 3:
                break

    if not ips:
        return None

    for ip in ips[:3]:
        ctx = extract_greynoise_context(ip)
        if ctx.get("riot"):
            actor = ctx.get("actor") or "Enterprise Service"
            return TriageVerdict(
                True,
                f"observable IP {ip} is verified benign enterprise infrastructure ({actor} / GreyNoise RIOT)",
            )
        if ctx.get("noise") and ctx.get("classification") == "benign":
            actor = ctx.get("actor") or "Internet Scanner"
            return TriageVerdict(
                True,
                f"observable IP {ip} is a known benign scanner ({actor}) - not an intrusion",
            )
        if ctx.get("noise") and ctx.get("classification") == "malicious":
            item.metadata["noise_classification"] = "mass_scanner"
            item.metadata["scanner_actor"] = ctx.get("actor", "")
            item.metadata["scanner_tags"] = ctx.get("tags", [])
        elif ctx.get("classification") == "unseen":
            item.metadata.setdefault("noise_classification", "targeted")

    return None


def triage(
    item: CTIItem,
    *,
    greynoise_api_key: str | None = None,
    anti_noise_enabled: bool = True,
    min_cve_year: int = 2021,
) -> TriageVerdict:
    """Park commentary, a topic essay with nothing to detect, or benign scanner noise.

    Errs toward drafting. An item is parked only on a positive signal -- a
    publisher category naming a commentary series, a title in a recurring
    non-technical shape, a paragraph that names no intrusion, or an observable
    confirmed as benign infrastructure. A short blurb is not parked for lack
    of detail.
    """
    # A provider flags intel that expired while it waited for a draft slot.
    # Parking it is the point: silently skipping it is how OTX lost 23
    # high-signal pulses with no record that they existed.
    aged_out = item.metadata.get("aged_out")
    if aged_out:
        return TriageVerdict(True, f"aged out: {aged_out}")

    # Nuclei/capability templates are request recipes, not intrusion reports.
    # Research routinely burns 1-3 minutes then parks them as non-behavioral;
    # park here before enrichment/research spend.
    if item.metadata.get("evidence_profile") == "vulnerability_template" or (
        item.metadata.get("reference_only") and str(item.source or "").lower() == "nuclei"
    ):
        return TriageVerdict(
            True,
            "vulnerability/capability template is not an adversary behavior report",
        )

    for category in _categories(item):
        if category in _COMMENTARY_CATEGORIES:
            return TriageVerdict(
                True, f"publisher category {category!r} is commentary, not intelligence"
            )

    raw_title = (item.title or "").strip()
    stripped_title = _TITLE_PREFIX_RE.sub("", raw_title).strip()
    title_candidates = [raw_title] if raw_title == stripped_title else [raw_title, stripped_title]
    if (
        _REFERENCE_TITLE_RE.search(stripped_title)
        and not _CVE_RE.search(f"{stripped_title}\n{item.content or ''}")
        and not _OBSERVED_ATTACK_RE.search(f"{stripped_title}\n{item.content or ''}")
        and not _has_indicators(item)
    ):
        return TriageVerdict(
            True, "reference announcement or resilience guidance without an observed intrusion"
        )
    for pattern in _COMMENTARY_TITLE_PATTERNS:
        if any(pattern.search(candidate) for candidate in title_candidates):
            return TriageVerdict(
                True, f"title matches a recurring commentary shape ({pattern.pattern[:44]}...)"
            )

    if _is_out_of_scope_cisa_ics_advisory(item):
        return TriageVerdict(
            True,
            "CISA ICS/medical advisory from non-ICS feed (enable cisa_ics to ingest OT advisories)",
        )

    if _is_vendor_vulnerability_bulletin(item) and _bulletin_lacks_adversary_behavior(item):
        return TriageVerdict(
            True, "vendor vulnerability disclosure bulletin without observed adversary behavior"
        )

    if any(
        _KEV_CATALOG_ADDITION_RE.search(c) for c in title_candidates
    ) and _bulletin_lacks_adversary_behavior(item, check_active_exploitation=False):
        return TriageVerdict(
            True, "KEV catalog addition announcement without observed adversary behavior"
        )

    if reason := topic_without_intrusion(item):
        return TriageVerdict(True, reason)

    # Legacy CVE year gating: park vulnerability items targeting solely ancient CVEs
    if min_cve_year > 0:
        cves = extract_cves_from_item(item)
        if cves:
            years = extract_cve_years(cves)
            if years and all(y < min_cve_year for y in years):
                return TriageVerdict(
                    True,
                    f"targets legacy CVEs ({', '.join(sorted(cves))}) prior to minimum supported year {min_cve_year}",
                )

    # Legacy decommissioned platform gating: park items exclusively targeting obsolete enterprise software
    blob = f"{item.title or ''}\n{item.content or ''}"
    for pattern in _LEGACY_PLATFORM_PATTERNS:
        m = pattern.search(blob)
        if m and not _MODERN_PLATFORM_INDICATORS.search(blob):
            return TriageVerdict(
                True,
                f"targets decommissioned legacy enterprise software ({m.group(0)}) outside operational scope",
            )

    # Fast-filter actionability pre-triage: park marketing, webinars, or whitepapers that carry no observables
    indicators = item.metadata.get("indicators") or {}
    has_indicators = (
        any(bool(values) for values in indicators.values())
        if isinstance(indicators, dict)
        else bool(indicators)
    )
    if not has_indicators:
        text_sample = ((item.title or "") + " " + item.content[:400]).lower()
        if re.search(
            r"\b(?:whitepaper|e-?book|webinar|datasheet|case study|buyer'?s guide|sponsored by|schedule a demo|request a demo)\b",
            text_sample,
        ):
            return TriageVerdict(
                True, "marketing / whitepaper content without active adversary observables"
            )

    if anti_noise_enabled:
        an_verdict = anti_noise_verdict(item, greynoise_api_key=greynoise_api_key)
        if an_verdict is not None and an_verdict.park:
            return an_verdict

    return TriageVerdict(False)


def source_quality_verdict(item: CTIItem) -> TriageVerdict | None:
    """Apply provider-declared evidence limits independently of article triage.

    Provider metadata is the reliable signal for machine-generated sample
    and archive records: a prose-shaped blurb must not upgrade those records
    into behavioral reporting. Malware samples with real hashes remain
    eligible for the deterministic indicator-sweep route; repository archive
    metadata without endpoint indicators is held for a richer source.
    """
    profile = str(item.metadata.get("evidence_profile", "")).strip().lower()
    if profile == "sample_metadata":
        indicators = item.metadata.get("indicators") or {}
        has_indicators = (
            any(bool(values) for values in indicators.values())
            if isinstance(indicators, dict)
            else bool(indicators)
        )
        if has_indicators:
            return TriageVerdict(False)
        return TriageVerdict(
            True,
            "sample catalog entry has no routable indicators and no reported behavior",
        )
    if profile == "archive_metadata":
        return TriageVerdict(
            True,
            "repository archive metadata names files but contains no extracted behavior or endpoint indicators",
        )
    return None
