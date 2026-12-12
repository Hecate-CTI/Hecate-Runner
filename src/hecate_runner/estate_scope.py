"""Estate scope filtering against the workspace's ``knowledge/environment.md`` contract.

Parses the verified asset, operating-system, and telemetry availability tables
from ``knowledge/environment.md`` and checks whether an incoming CTI item or
drafted hypothesis targets an application or platform deployed in the estate.

Unverified starter templates (``Profile status: unverified-template``) or missing
profiles fail open so unconfigured workspaces and tests keep drafting normally.
"""

from __future__ import annotations

import logging
import re
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path

from hecate_runner.cti import CTIItem
from hecate_runner.cti_triage import extract_cves_from_item

log = logging.getLogger(__name__)

_PROFILE_STATUS_RE = re.compile(r"\*\*Profile status:\*\*\s*([^\n\r]+)", re.IGNORECASE)
_CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)
_TARGET_SYSTEM_RE = re.compile(r"(?im)^Target System:\s*(.+)$")
_CISA_TARGET_RE = re.compile(
    r"(?i)\bCVE-\d{4}-\d{4,7}\s+is a known exploited vulnerability in\s+([^.\n]+)"
)
_NUCLEI_TITLE_RE = re.compile(r"(?i)^Nuclei template:\s*[^-]+-\s*(.+)$")
_UNKNOWN_VALUES = frozenset({"", "unknown", "not verified", "not assigned", "n/a", "none", "-"})

# Tokens too generic to match standalone as an estate application name.
# Example: "Drupal Core" must match "drupal", never "core" (which would match "WordPress Core").
_GENERIC_APP_TOKENS = frozenset(
    {
        "access",
        "ai",
        "agent",
        "app",
        "application",
        "applications",
        "base",
        "business",
        "client",
        "cloud",
        "conductor",
        "container",
        "containers",
        "core",
        "edition",
        "enterprise",
        "exploitation",
        "gateway",
        "group",
        "identity",
        "impact",
        "infostealer",
        "infostealers",
        "initial",
        "instance",
        "instances",
        "linux",
        "localhost",
        "lts",
        "macos",
        "manager",
        "none",
        "open",
        "os",
        "platform",
        "platforms",
        "plus",
        "pro",
        "runtime",
        "saas",
        "server",
        "service",
        "services",
        "source",
        "stack",
        "system",
        "systems",
        "threat",
        "unknown",
        "version",
        "versions",
        "web",
        "windows",
    }
)

# Standard base-OS / ubiquitous POSIX components that belong to a declared Linux/macOS OS
# rather than a separate third-party enterprise application.
_BASE_OS_COMPONENTS = frozenset(
    {
        "bash",
        "curl",
        "darwin",
        "debian",
        "glibc",
        "gnu",
        "kernel",
        "linux",
        "linux kernel",
        "macos",
        "openssl",
        "openssh",
        "python",
        "sudo",
        "systemd",
        "ubuntu",
        "wget",
        "zlib",
        "zsh",
    }
)

_NON_TARGET_METADATA_TAGS = frozenset(
    {
        "cve",
        "kev",
        "rce",
        "lfi",
        "rfi",
        "sqli",
        "xss",
        "ssrf",
        "xxe",
        "ssti",
        "auth-bypass",
        "unauth",
        "edb-id",
        "packetstorm",
        "huntr",
        "intrusive",
        "misc",
        "exposure",
        "misconfig",
        "default-login",
        "tech",
        "detect",
        "panel",
        "login",
    }
)

_GENERIC_INFRA_ASSETS = frozenset(
    {"splunk", "splunk enterprise", "docker", "container runtime", "elasticsearch", "kibana"}
)
_MOBILE_PLATFORMS = frozenset({"android", "ios", "ipados", "mobile"})
_SAAS_PLATFORMS = frozenset(
    {
        "saas",
        "office 365",
        "microsoft 365",
        "azure ad",
        "entra id",
        "google workspace",
        "okta",
        "salesforce",
        "servicenow",
    }
)

# Curated catalog of recognizable third-party enterprise software / CMS / appliance targets
# used when CTI items arrive without structured vendor/product metadata (e.g. RSS/OTX).
# Each entry is checked against the declared estate profile before flagging out-of-scope,
# so adding any of these technologies to environment.md automatically allows it.
_FOREIGN_PRODUCT_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "WordPress",
        re.compile(
            r"\b(?:wordpress|wp-content|wp-admin|wp-login|wp-plugin|w3[\s_-]*total[\s_-]*cache|"
            r"wp[\s_-]*maps[\s_-]*pro|avada[\s_-]*builder|elementor|woocommerce|"
            r"contact[\s_-]*form[\s_-]*7|yoast[\s_-]*seo|litespeed[\s_-]*cache|wpbakery)\b",
            re.IGNORECASE,
        ),
    ),
    ("Joomla", re.compile(r"\bjoomla\b", re.IGNORECASE)),
    ("Magento", re.compile(r"\bmagento\b", re.IGNORECASE)),
    ("SOGo", re.compile(r"\bsogo\b", re.IGNORECASE)),
    ("Node-RED", re.compile(r"\bnode[\s_-]?red\b", re.IGNORECASE)),
    ("FreeSWITCH", re.compile(r"\bfreeswitch\b", re.IGNORECASE)),
    ("JetBrains TeamCity", re.compile(r"\b(?:jetbrains\s+)?teamcity\b", re.IGNORECASE)),
    ("Flowise", re.compile(r"\bflowise\b", re.IGNORECASE)),
    (
        "Citrix NetScaler",
        re.compile(r"\b(?:netscaler|citrix\s+(?:adc|gateway|netscaler))\b", re.IGNORECASE),
    ),
    (
        "VMware",
        re.compile(
            r"\b(?:vmware|vcenter|vsphere|vrealize|esxi|vmware\s+horizon|view\s+planner)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "Fortinet",
        re.compile(
            r"\b(?:fortinet|fortigate|fortios|fortimanager|fortiweb|fortisiem)\b", re.IGNORECASE
        ),
    ),
    (
        "Cisco",
        re.compile(
            r"\b(?:cisco\s+(?:expressway|telepresence|ios\s+xe|asa|ftd|anyconnect|ise|cucm|"
            r"secure\s+email|ucs|catalyst))\b",
            re.IGNORECASE,
        ),
    ),
    (
        "Ivanti",
        re.compile(
            r"\b(?:ivanti|pulse\s+secure|connect\s+secure|epmm|mobileiron)\b", re.IGNORECASE
        ),
    ),
    (
        "Microsoft Exchange / SharePoint / IIS",
        re.compile(
            r"\b(?:microsoft\s+exchange|exchange\s+server|sharepoint|microsoft\s+iis)\b",
            re.IGNORECASE,
        ),
    ),
    ("Zimbra", re.compile(r"\bzimbra\b", re.IGNORECASE)),
    ("Roundcube", re.compile(r"\broundcube\b", re.IGNORECASE)),
    (
        "Atlassian Confluence / Jira",
        re.compile(r"\b(?:confluence|jira|bitbucket|atlassian)\b", re.IGNORECASE),
    ),
    ("GitLab", re.compile(r"\bgitlab\b", re.IGNORECASE)),
    ("Jenkins", re.compile(r"\bjenkins\b", re.IGNORECASE)),
    ("Elasticsearch / Kibana", re.compile(r"\b(?:elasticsearch|kibana)\b", re.IGNORECASE)),
    ("F5 BIG-IP", re.compile(r"\b(?:f5\s+big-ip|big-ip)\b", re.IGNORECASE)),
    ("SonicWall", re.compile(r"\bsonicwall\b", re.IGNORECASE)),
    ("Barracuda", re.compile(r"\bbarracuda\b", re.IGNORECASE)),
    (
        "Check Point",
        re.compile(
            r"\bcheck\s*point\s+(?:security\s+gateway|quantum|harmony|cloudguard)\b",
            re.IGNORECASE,
        ),
    ),
    ("pfSense / OPNsense", re.compile(r"\b(?:pfsense|opnsense)\b", re.IGNORECASE)),
    (
        "MOVEit / GoAnywhere / CrushFTP",
        re.compile(r"\b(?:moveit|goanywhere|crushftp)\b", re.IGNORECASE),
    ),
    ("SolarWinds", re.compile(r"\bsolarwinds\b", re.IGNORECASE)),
    (
        "ConnectWise / ScreenConnect",
        re.compile(r"\b(?:connectwise|screenconnect)\b", re.IGNORECASE),
    ),
    ("ManageEngine", re.compile(r"\bmanageengine\b", re.IGNORECASE)),
    ("ColdFusion / Lucee", re.compile(r"\b(?:coldfusion|lucee)\b", re.IGNORECASE)),
    ("DrayTek", re.compile(r"\bdraytek\b", re.IGNORECASE)),
    ("Jellyfin", re.compile(r"\bjellyfin\b", re.IGNORECASE)),
    ("Rocket.Chat", re.compile(r"\brocket\.?chat\b", re.IGNORECASE)),
    ("MovableType", re.compile(r"\bmovable\s*type\b", re.IGNORECASE)),
    (
        "Apache Struts / Tomcat",
        re.compile(r"\b(?:apache\s+struts|apache\s+tomcat)\b", re.IGNORECASE),
    ),
    ("SAP NetWeaver", re.compile(r"\bsap\s+netweaver\b", re.IGNORECASE)),
    (
        "Oracle WebLogic / E-Business",
        re.compile(
            r"\b(?:oracle\s+weblogic|weblogic\s+server|oracle\s+e-business)\b", re.IGNORECASE
        ),
    ),
    ("Nextcloud / OwnCloud", re.compile(r"\b(?:nextcloud|owncloud)\b", re.IGNORECASE)),
    ("Zabbix", re.compile(r"\bzabbix\b", re.IGNORECASE)),
    ("Grafana", re.compile(r"\bgrafana\b", re.IGNORECASE)),
    ("ServiceNow", re.compile(r"\bservicenow\b", re.IGNORECASE)),
    ("Okta", re.compile(r"\bokta\b", re.IGNORECASE)),
)

_WINDOWS_HOST_SUBSYSTEM_RE = re.compile(
    r"\b(?:windows\s+(?:10|11)\s+wsl2?|wslc?\.exe|windows\s+subsystem\s+for\s+linux|container\.exe)\b",
    re.IGNORECASE,
)
_WINDOWS_ONLY_RE = re.compile(
    r"\b(?:windows\s+(?:server|10|11|xp|7|8|defender|registry|kernel|event\s+id)|microsoft\s+windows|"
    r"active\s+directory|ntlm|lsass(?:\.exe)?|win32k?|ntoskrnl|svchost\.exe|explorer\.exe|"
    r"mshtml|powershell\.exe|cmd\.exe|certutil\.exe|bitsadmin\.exe|regsvr32|rundll32|"
    r"wmic|schtasks|msiexec|mshta(?:\.exe)?|cscript(?:\.exe)?|wscript(?:\.exe)?|"
    r"hklm\\|hkcu\\|hkey_local_machine|hkey_current_user|"
    r"[a-z]:\\(?:users|windows|programdata)\\)\b|\.(?:msi|lnk)\b",
    re.IGNORECASE,
)
_MOBILE_ONLY_RE = re.compile(
    r"\b(?:android\s+(?:banking\s+)?(?:trojans?|malware|rats?|stealers?|spyware|loaders?|backdoors?|botnets?|apks?)|"
    r"(?:ios|iphone|ipad)\s+(?:spyware|malware|implants?|jailbreaks?|exploits?)|"
    r"dex\s+payloads?|dalvik|adb\s+(?:shell|connect))\b|\.apk\b",
    re.IGNORECASE,
)
_SAAS_TENANT_RE = re.compile(
    r"\b(?:microsoft\s+365|office\s+365|m365|o365|entra\s+id|azure\s+ad|google\s+workspace)\b",
    re.IGNORECASE,
)
_UNIX_OR_MAC_RE = re.compile(
    r"\b(?:linux|ubuntu|debian|rhel|centos|macos|darwin|unix|/bin/sh|/bin/bash|container|docker)\b",
    re.IGNORECASE,
)


def _strip_markdown_formatting(text: str) -> str:
    """Remove inline backticks and markdown links from table cells."""
    cleaned = re.sub(r"\[([^\]]+)\]\([^)]+\)", r"\1", text)
    cleaned = cleaned.replace("`", "")
    return re.sub(r"\s+", " ", cleaned).strip()


def _is_placeholder(value: str) -> bool:
    norm = value.strip().lower()
    if norm in _UNKNOWN_VALUES:
        return True
    return norm.startswith("[") and norm.endswith("]")


def _extract_table_rows(markdown: str, heading_pattern: str) -> list[list[str]]:
    """Extract Markdown table data rows under a specific ``##`` heading."""
    m = re.search(heading_pattern, markdown, re.IGNORECASE | re.MULTILINE)
    if not m:
        return []
    section = markdown[m.end() :]
    next_heading = re.search(r"^##\s+", section, re.MULTILINE)
    if next_heading:
        section = section[: next_heading.start()]

    rows: list[list[str]] = []
    for line in section.splitlines():
        stripped = line.strip()
        if not stripped.startswith("|"):
            continue
        cells = [_strip_markdown_formatting(c) for c in stripped.strip("|").split("|")]
        if not cells:
            continue
        # Skip header separator rows like |---|---|
        if all(set(c.replace(" ", "")) <= {"-", ":"} for c in cells if c):
            continue
        rows.append(cells)
    # Drop the header row when present
    if len(rows) > 1 and rows[0][0].lower() in {"scope", "source / event family"}:
        return rows[1:]
    return rows


def _extract_os_tokens(raw: str) -> list[str]:
    tokens: list[str] = []
    for part in re.split(r"[,;/()]+", raw):
        norm = part.strip().lower()
        if not norm or _is_placeholder(norm):
            continue
        for candidate in (
            "linux",
            "ubuntu",
            "debian",
            "rhel",
            "centos",
            "alpine",
            "macos",
            "darwin",
            "windows",
            "android",
            "ios",
            "ipados",
            "mobile",
        ):
            if re.search(rf"\b{re.escape(candidate)}\b", norm) and candidate not in tokens:
                tokens.append(candidate)
    return tokens


def _extract_app_tokens_and_phrases(raw: str) -> tuple[list[str], list[str]]:
    """Extract normalized multi-word phrases and distinctive product tokens from a scope cell."""
    phrases: list[str] = []
    tokens: list[str] = []
    for chunk in re.split(r"[,;/]+", raw):
        chunk_clean = chunk.strip()
        if not chunk_clean or _is_placeholder(chunk_clean):
            continue
        # Separate parenthetical endpoint/URL notes e.g. "PAN-OS GlobalProtect (hipreport.esp)"
        paren_parts = [p.strip() for p in re.split(r"[()]+", chunk_clean) if p.strip()]
        for part in paren_parts:
            low = part.lower()
            if _is_placeholder(low) or low.startswith(("http", "/")) or "localhost" in low:
                continue
            if low not in phrases and low not in _GENERIC_APP_TOKENS and len(low) >= 3:
                phrases.append(low)
            for word in re.findall(r"[a-z0-9][a-z0-9._-]{1,}", low):
                w = word.strip("._-")
                if (
                    len(w) < 4
                    or w in _GENERIC_APP_TOKENS
                    or w.isdigit()
                    or w.startswith("http")
                    or re.fullmatch(r"(?:\d{1,3}\.){3}\d{1,3}", w)
                    or re.fullmatch(r"v\d+(?:\.\d+)*", w)
                ):
                    continue
                if w not in tokens:
                    tokens.append(w)
    return phrases, tokens


def _normalize_text(text: str) -> str:
    return re.sub(r"[\s_]+", " ", text.lower()).strip()


def _word_match(needle: str, haystack: str) -> bool:
    if not needle or not haystack:
        return False
    norm_needle = _normalize_text(needle)
    norm_hay = _normalize_text(haystack)
    if not norm_needle:
        return False
    pattern = rf"(?<![a-z0-9]){re.escape(norm_needle)}(?![a-z0-9])"
    return bool(re.search(pattern, norm_hay))


@dataclass(frozen=True)
class EstateProfile:
    """Structured representation of ``knowledge/environment.md``."""

    is_verified: bool
    profile_status: str = "missing"
    operating_systems: tuple[str, ...] = ()
    applications: tuple[str, ...] = ()
    application_phrases: tuple[str, ...] = ()
    priority_cves: tuple[str, ...] = ()
    explicit_non_windows: bool = False
    explicit_non_mobile: bool = False
    unavailable_categories: tuple[str, ...] = ()
    raw_scope_text: str = ""

    @classmethod
    def from_workspace(cls, workspace: Path) -> EstateProfile:
        """Load and parse ``knowledge/environment.md`` from ``workspace``."""
        env_path = workspace / "knowledge" / "environment.md"
        try:
            text = env_path.read_text(encoding="utf-8")
        except OSError:
            return cls(is_verified=False, profile_status="missing")
        return cls.from_markdown(text)

    @classmethod
    def from_markdown(cls, text: str) -> EstateProfile:
        """Parse an environment profile from markdown content."""
        if not text.strip():
            return cls(is_verified=False, profile_status="empty")

        status_match = _PROFILE_STATUS_RE.search(text)
        profile_status = status_match.group(1).strip().lower() if status_match else "unknown"
        if (
            not profile_status
            or "unverified" in profile_status
            or "template" in profile_status
            or profile_status == "unknown"
        ):
            return cls(is_verified=False, profile_status=profile_status or "unverified")

        scope_rows = _extract_table_rows(text, r"^##\s+Asset\s+and\s+technology\s+scope\b")
        os_list: list[str] = []
        app_phrases: list[str] = []
        app_tokens: list[str] = []
        priority_cves: list[str] = []
        raw_parts: list[str] = []

        for row in scope_rows:
            if len(row) < 2:
                continue
            key = row[0].lower()
            val = row[1].strip()
            if _is_placeholder(val):
                continue
            if "operating system" in key:
                raw_parts.append(val)
                for tok in _extract_os_tokens(val):
                    if tok not in os_list:
                        os_list.append(tok)
            elif any(
                k in key
                for k in (
                    "application",
                    "exposed service",
                    "cloud",
                    "saas",
                    "identity",
                    "included host",
                    "critical asset",
                )
            ):
                raw_parts.append(val)
                phrases, tokens = _extract_app_tokens_and_phrases(val)
                for p in phrases:
                    if p not in app_phrases:
                        app_phrases.append(p)
                for t in tokens:
                    if t not in app_tokens:
                        app_tokens.append(t)
            elif "threat priorit" in key:
                raw_parts.append(val)
                for cve in _CVE_RE.findall(val):
                    cu = cve.upper()
                    if cu not in priority_cves:
                        priority_cves.append(cu)

        telemetry_rows = _extract_table_rows(text, r"^##\s+Telemetry\s+availability\s+contract\b")
        unavailable: list[str] = []
        mentions_non_windows = False
        for row in telemetry_rows:
            if len(row) < 2:
                continue
            family = row[0].strip().lower()
            row_status = row[1].strip().lower()
            row_blob = " ".join(row).lower()
            if row_status == "unavailable":
                unavailable.append(family)
            if "non-windows" in row_blob or "windows endpoints not deployed" in row_blob:
                mentions_non_windows = True

        has_declared_scope = bool(os_list or app_tokens or app_phrases)
        if not has_declared_scope:
            return cls(is_verified=False, profile_status=profile_status)

        explicit_non_windows = mentions_non_windows or (bool(os_list) and "windows" not in os_list)
        explicit_non_mobile = bool(os_list) and not any(m in _MOBILE_PLATFORMS for m in os_list)
        all_apps = tuple(dict.fromkeys([*app_tokens, *app_phrases]))
        return cls(
            is_verified=True,
            profile_status=profile_status,
            operating_systems=tuple(os_list),
            applications=all_apps,
            application_phrases=tuple(app_phrases),
            priority_cves=tuple(priority_cves),
            explicit_non_windows=explicit_non_windows,
            explicit_non_mobile=explicit_non_mobile,
            unavailable_categories=tuple(unavailable),
            raw_scope_text=" ".join(raw_parts).lower(),
        )


@dataclass(frozen=True)
class EstateScopeDecision:
    """Result of checking a CTI item or draft against the estate profile."""

    in_scope: bool
    reason: str
    check_basis: str
    detected_targets: tuple[str, ...] = ()
    matched_assets: tuple[str, ...] = ()


# workspace resolve() -> (mtime_ns or None if missing, filter)
_FILTER_CACHE: dict[Path, tuple[int | None, EstateScopeFilter]] = {}


def clear_estate_scope_cache() -> None:
    """Drop cached estate profiles (tests / after writing environment.md)."""
    _FILTER_CACHE.clear()


class EstateScopeFilter:
    """Evaluates whether CTI items or hypotheses match the workspace's declared estate."""

    def __init__(self, profile: EstateProfile):
        self.profile = profile

    @classmethod
    def from_workspace(cls, workspace: Path) -> EstateScopeFilter:
        """Load ``knowledge/environment.md``, reusing a process-local mtime cache."""
        root = workspace.resolve()
        env_path = root / "knowledge" / "environment.md"
        try:
            mtime_ns: int | None = env_path.stat().st_mtime_ns
        except OSError:
            mtime_ns = None
        cached = _FILTER_CACHE.get(root)
        if cached is not None and cached[0] == mtime_ns:
            return cached[1]
        filt = cls(EstateProfile.from_workspace(root))
        _FILTER_CACHE[root] = (mtime_ns, filt)
        return filt

    def _matches_estate_asset(self, text: str) -> list[str]:
        matched: list[str] = []
        for asset in self.profile.applications:
            if _word_match(asset, text) and asset not in matched:
                matched.append(asset)
        return matched

    def _is_base_os_target(self, target: str) -> bool:
        norm = _normalize_text(target)
        if norm in self.profile.operating_systems:
            return True
        if norm in _BASE_OS_COMPONENTS:
            return any(
                os_name in self.profile.operating_systems
                for os_name in ("linux", "ubuntu", "debian", "macos", "darwin")
            )
        return False

    @staticmethod
    def _extract_structured_targets(item: CTIItem) -> list[str]:
        """Extract declared product/vendor targets from structured CTI metadata or headers."""
        targets: list[str] = []
        meta = item.metadata or {}

        vendor = str(meta.get("vendor") or "").strip()
        product = str(meta.get("product") or "").strip()
        vendor_clean = (
            "" if vendor.lower() in {"", "unknown", "unknown vendor", "n/a", "-"} else vendor
        )
        if product and product.lower() not in {"unknown", "n/a", "-"}:
            targets.append(f"{vendor_clean} {product}".strip() if vendor_clean else product)
        elif vendor_clean:
            targets.append(vendor_clean)

        if not targets and item.content:
            m = _TARGET_SYSTEM_RE.search(item.content)
            if m:
                raw_sys = m.group(1).strip()
                cleaned = re.sub(r"(?i)\bunknown\s+vendor\b", "", raw_sys).strip(" :-")
                if cleaned and cleaned.lower() not in {"unknown", "n/a"}:
                    targets.append(cleaned)

        if not targets and item.content:
            m = _CISA_TARGET_RE.search(item.content)
            if m:
                cand = m.group(1).strip(" :-")
                if cand and cand.lower() not in {"unknown", "n/a"}:
                    targets.append(cand)

        # Nuclei templates carry structured_document.info.{name,tags}
        structured = meta.get("structured_document")
        if isinstance(structured, dict) and isinstance(structured.get("info"), dict):
            info = structured["info"]
            raw_tags = info.get("tags") or []
            if isinstance(raw_tags, str):
                raw_tags = [t.strip() for t in raw_tags.split(",") if t.strip()]
            for tag in raw_tags:
                t_str = str(tag).strip()
                t_low = t_str.lower()
                if (
                    t_low
                    and t_low not in _NON_TARGET_METADATA_TAGS
                    and not re.fullmatch(r"cve\d{4}", t_low)
                    and t_str not in targets
                ):
                    targets.append(t_str)
            info_name = str(info.get("name") or "").strip()
            if info_name and info_name not in targets:
                targets.append(info_name)
        elif not targets and item.title:
            m = _NUCLEI_TITLE_RE.match(item.title.strip())
            if m:
                targets.append(m.group(1).strip())

        return targets

    def evaluate(
        self,
        item: CTIItem,
        *,
        hypothesis_text: str = "",
        platforms: Sequence[str] = (),
        research_text: str = "",
    ) -> EstateScopeDecision:
        """Return whether ``item`` (and optional hypothesis/platforms) falls inside the estate."""
        if not self.profile.is_verified:
            return EstateScopeDecision(
                in_scope=True,
                reason="no verified environment profile",
                check_basis="unverified_profile",
            )

        # 1. Explicit priority CVEs declared in environment.md always stay in scope.
        cves = extract_cves_from_item(item)
        if hypothesis_text:
            for cve in _CVE_RE.findall(hypothesis_text):
                cves.add(cve.upper())
        for cve in sorted(cves):
            if cve in self.profile.priority_cves:
                return EstateScopeDecision(
                    in_scope=True,
                    reason=f"matches threat priority {cve} in environment.md",
                    check_basis="matched_priority_cve",
                    matched_assets=(cve,),
                )

        # 2. Structured vendor/product checks (VulnCheck KEV, CISA KEV, Nuclei templates).
        structured_targets = self._extract_structured_targets(item)
        if structured_targets:
            combined_structured = " ".join(structured_targets)
            matched = self._matches_estate_asset(combined_structured)
            if matched:
                return EstateScopeDecision(
                    in_scope=True,
                    reason=f"targets estate asset {', '.join(matched)}",
                    check_basis="matched_estate_asset",
                    matched_assets=tuple(matched),
                )

            # Check if structured target is a declared OS / base-OS package.
            if any(self._is_base_os_target(t) for t in structured_targets):
                return EstateScopeDecision(
                    in_scope=True,
                    reason=f"targets declared OS component ({structured_targets[0]})",
                    check_basis="matched_estate_asset",
                    matched_assets=(structured_targets[0],),
                )

            # Explicit product metadata (VulnCheck/CISA KEV) that did not match any estate
            # asset or base OS is out of scope.
            if (
                (item.metadata or {}).get("product")
                or _TARGET_SYSTEM_RE.search(item.content or "")
                or _CISA_TARGET_RE.search(item.content or "")
            ):
                label = structured_targets[0]
                return EstateScopeDecision(
                    in_scope=False,
                    reason=f"targets {label}, which is not in verified environment.md",
                    check_basis="foreign_product",
                    detected_targets=(label,),
                )

        # 3. Unstructured / post-research text matching: check title & hypothesis first
        # so incidental mentions of infrastructure (e.g. "Docker" or "Splunk") in prose
        # never mask a foreign primary target named in the title/hypothesis.
        primary_text = "\n".join(part for part in (item.title or "", hypothesis_text) if part)
        lead_text = "\n".join(part for part in (primary_text, (item.content or "")[:1500]) if part)

        def _find_foreign(text: str) -> list[str]:
            hits: list[str] = []
            for label, pattern in _FOREIGN_PRODUCT_PATTERNS:
                if (
                    pattern.search(text)
                    and not _word_match(label, self.profile.raw_scope_text)
                    and not self._matches_estate_asset(label)
                ):
                    hits.append(label)
            return hits

        matched_primary = self._matches_estate_asset(primary_text)
        if matched_primary:
            return EstateScopeDecision(
                in_scope=True,
                reason=f"matches verified estate asset {', '.join(matched_primary)}",
                check_basis="matched_estate_asset",
                matched_assets=tuple(matched_primary),
            )

        foreign_primary = _find_foreign(primary_text)
        if foreign_primary:
            return EstateScopeDecision(
                in_scope=False,
                reason=(
                    f"targets {', '.join(foreign_primary)}, which is not in verified environment.md"
                ),
                check_basis="foreign_product",
                detected_targets=tuple(foreign_primary),
            )

        matched_lead = self._matches_estate_asset(lead_text)
        foreign_hits = _find_foreign(lead_text)
        specific_lead = [m for m in matched_lead if m not in _GENERIC_INFRA_ASSETS]
        if specific_lead:
            return EstateScopeDecision(
                in_scope=True,
                reason=f"matches verified estate asset {', '.join(specific_lead)}",
                check_basis="matched_estate_asset",
                matched_assets=tuple(specific_lead),
            )

        if foreign_hits:
            return EstateScopeDecision(
                in_scope=False,
                reason=(
                    f"targets {', '.join(foreign_hits)}, which is not in verified environment.md"
                ),
                check_basis="foreign_product",
                detected_targets=tuple(foreign_hits),
            )

        if matched_lead:
            return EstateScopeDecision(
                in_scope=True,
                reason=f"matches verified estate asset {', '.join(matched_lead)}",
                check_basis="matched_estate_asset",
                matched_assets=tuple(matched_lead),
            )

        # If Nuclei template had structured tags/name that matched neither estate nor base OS,
        # check if it's a product-specific HTTP template outside estate scope.
        if structured_targets and item.source == "nuclei":
            label = structured_targets[-1]
            return EstateScopeDecision(
                in_scope=False,
                reason=f"Nuclei template targets {label}, which is not in verified environment.md",
                check_basis="foreign_product",
                detected_targets=(label,),
            )

        # 4. OS / platform & telemetry availability checks.
        norm_platforms = {p.strip().lower() for p in platforms if str(p).strip()}
        saas_unavailable = any("saas" in cat for cat in self.profile.unavailable_categories)

        if saas_unavailable:
            if norm_platforms and norm_platforms <= _SAAS_PLATFORMS:
                return EstateScopeDecision(
                    in_scope=False,
                    reason="targets SaaS platforms only; SaaS audit telemetry is unavailable in environment.md",
                    check_basis="unavailable_telemetry",
                    detected_targets=tuple(sorted(norm_platforms)),
                )
            if not norm_platforms:
                primary_saas = _SAAS_TENANT_RE.search(primary_text)
                if (
                    primary_saas
                    and not _word_match(primary_saas.group(0), self.profile.raw_scope_text)
                    and not _UNIX_OR_MAC_RE.search(primary_text)
                ):
                    tenant = primary_saas.group(0)
                    return EstateScopeDecision(
                        in_scope=False,
                        reason=f"targets {tenant}; SaaS audit telemetry is unavailable in environment.md",
                        check_basis="unavailable_telemetry",
                        detected_targets=(tenant,),
                    )
                lead_saas = _SAAS_TENANT_RE.search(lead_text)
                if (
                    lead_saas
                    and not _word_match(lead_saas.group(0), self.profile.raw_scope_text)
                    and not _UNIX_OR_MAC_RE.search(lead_text)
                ):
                    tenant = lead_saas.group(0)
                    return EstateScopeDecision(
                        in_scope=False,
                        reason=f"targets {tenant}; SaaS audit telemetry is unavailable in environment.md",
                        check_basis="unavailable_telemetry",
                        detected_targets=(tenant,),
                    )

        if self.profile.explicit_non_windows:
            if item.source == "msrc":
                return EstateScopeDecision(
                    in_scope=False,
                    reason="MSRC advisory targets Microsoft/Windows; verified environment.md is non-Windows",
                    check_basis="unavailable_platform",
                    detected_targets=("Windows",),
                )
            if (
                norm_platforms
                and "windows" in norm_platforms
                and norm_platforms
                <= ({"windows"} | (_SAAS_PLATFORMS if saas_unavailable else set()))
            ):
                return EstateScopeDecision(
                    in_scope=False,
                    reason="targets Windows platform only; verified environment.md is non-Windows",
                    check_basis="unavailable_platform",
                    detected_targets=("Windows",),
                )
            if _WINDOWS_HOST_SUBSYSTEM_RE.search(lead_text):
                return EstateScopeDecision(
                    in_scope=False,
                    reason="targets Windows host subsystem (WSL2); verified environment.md is non-Windows",
                    check_basis="unavailable_platform",
                    detected_targets=("Windows",),
                )
            if (
                not norm_platforms
                and _WINDOWS_ONLY_RE.search(lead_text)
                and not _UNIX_OR_MAC_RE.search(lead_text)
            ):
                return EstateScopeDecision(
                    in_scope=False,
                    reason="targets Windows-specific components; verified environment.md is non-Windows",
                    check_basis="unavailable_platform",
                    detected_targets=("Windows",),
                )

        if self.profile.explicit_non_mobile:
            if norm_platforms and norm_platforms <= _MOBILE_PLATFORMS:
                return EstateScopeDecision(
                    in_scope=False,
                    reason="targets mobile OS only; verified environment.md is non-mobile",
                    check_basis="unavailable_platform",
                    detected_targets=("Mobile",),
                )
            if (
                not norm_platforms
                and _MOBILE_ONLY_RE.search(primary_text)
                and not _UNIX_OR_MAC_RE.search(primary_text)
            ):
                return EstateScopeDecision(
                    in_scope=False,
                    reason="targets Android/iOS mobile threats; verified environment.md is non-mobile",
                    check_basis="unavailable_platform",
                    detected_targets=("Mobile",),
                )
            if (
                not norm_platforms
                and _MOBILE_ONLY_RE.search(lead_text)
                and not _UNIX_OR_MAC_RE.search(lead_text)
            ):
                return EstateScopeDecision(
                    in_scope=False,
                    reason="targets Android/iOS mobile threats; verified environment.md is non-mobile",
                    check_basis="unavailable_platform",
                    detected_targets=("Mobile",),
                )

        _ = research_text  # reserved for future research-evidence heuristics
        return EstateScopeDecision(
            in_scope=True,
            reason="no estate scope conflict detected",
            check_basis="generic_in_scope",
        )
