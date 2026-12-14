"""Tests for EstateScopeFilter and orchestrator knowledge/environment.md gating."""

from __future__ import annotations

from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest
import yaml

from hecate_runner.config import Settings
from hecate_runner.cti import CTIItem
from hecate_runner.cti.single import SingleItemProvider
from hecate_runner.estate_scope import EstateProfile, EstateScopeFilter
from hecate_runner.hecate_client import HypothesisResult, ResearchResult, TechniqueMetadata
from hecate_runner.orchestrator import Orchestrator
from hecate_runner.parked_store import list_parked

_VERIFIED_ENV_MD = """# Environment Profile — Verified Lab Profile

**Profile status:** verified-lab-profile
**Last verified:** 2026-11-27

## Asset and technology scope

| Scope | Verified value | Verification source / date / owner |
|---|---|---|
| Included hosts, groups and critical assets | `fw-edge-01`, `ai-worker-01`, `salt-master-01`, `web-drupal-01`, `mac-workstation-09` | Splunk / 2026-11-27 |
| Operating systems / versions | Linux (Ubuntu 24.04 LTS / Debian container base), macOS 15 (Sequoia / Mach-O) | Sensor / 2026-11-27 |
| Applications / exposed services | PAN-OS GlobalProtect (`hipreport.esp`), GPUStack AI (`/v2/inference-backends`), SaltStack / HPE Juniper SSR Conductor, Drupal Core (`/jsonapi/`) | Telemetry / 2026-11-27 |
| Cloud / SaaS / identity platforms | Splunk Enterprise (`https://localhost:8089`), Docker / Container runtime | API / 2026-11-27 |
| Threat priorities and business impact | Initial access exploitation (CVE-2024-3400, CVE-2026-9082), macOS ClickFix infostealers | Matrix / 2026-11-27 |

## Telemetry availability contract

| Source / event family | Status | Index/table + provider/channel | Field mapping | Asset/tenant coverage | Retention + ingestion lag | Evidence / date / owner |
|---|---|---|---|---|---|---|
| Endpoint process and lineage | verified | `index=main` | `Image`, `CommandLine` | Linux, macOS | 30d | Verified |
| Registry events / persistence | unavailable | N/A (non-Windows target estate) | N/A | Windows endpoints not deployed in primary tier | N/A | Audit |
"""

_UNVERIFIED_TEMPLATE_MD = """# Environment Profile — Unverified Adopter Template

**Profile status:** unverified-template
**Last verified:** Not verified

## Asset and technology scope

| Scope | Verified value | Verification source / date / owner |
|---|---|---|
| Operating systems / versions | Unknown | Not verified |
| Applications / exposed services | Unknown | Not verified |
"""


class _QueueProvider:
    """Minimal multi-item CTI provider for orchestrator intake tests."""

    def __init__(self, items: list[CTIItem]) -> None:
        self._items = list(items)
        self.acked: list[CTIItem] = []

    def next_item(self) -> CTIItem | None:
        return self._items[0] if self._items else None

    def acknowledge(self, item: CTIItem) -> None:
        if self._items and self._items[0] is item:
            self._items.pop(0)
        self.acked.append(item)


def _write_verified_env(workspace: Path, content: str = _VERIFIED_ENV_MD) -> None:
    env_path = workspace / "knowledge" / "environment.md"
    env_path.parent.mkdir(parents=True, exist_ok=True)
    env_path.write_text(content, encoding="utf-8")


# ---------------------------------------------------------------------------
# Unit tests: EstateProfile & EstateScopeFilter
# ---------------------------------------------------------------------------


def test_profile_unverified_or_missing_fails_open(tmp_path: Path) -> None:
    assert EstateProfile.from_workspace(tmp_path).is_verified is False

    _write_verified_env(tmp_path, _UNVERIFIED_TEMPLATE_MD)
    assert EstateProfile.from_workspace(tmp_path).is_verified is False

    filt = EstateScopeFilter.from_workspace(tmp_path)
    wp_item = CTIItem(
        source="vulncheck",
        identifier="CVE-2026-9282",
        title="VulnCheck KEV: CVE-2026-9282 - Unknown Vendor w3_total_cache",
        content="Target System: Unknown Vendor w3_total_cache",
        metadata={"vendor": "Unknown Vendor", "product": "w3_total_cache"},
    )
    decision = filt.evaluate(wp_item)
    assert decision.in_scope is True
    assert decision.check_basis == "unverified_profile"


def test_profile_parses_verified_assets_without_generic_core_leak() -> None:
    profile = EstateProfile.from_markdown(_VERIFIED_ENV_MD)
    assert profile.is_verified is True
    assert profile.explicit_non_windows is True
    assert "drupal" in profile.applications
    assert "pan-os" in profile.applications
    assert "gpustack" in profile.applications
    assert "saltstack" in profile.applications
    assert "core" not in profile.applications
    assert "ai" not in profile.applications
    assert "CVE-2024-3400" in profile.priority_cves
    assert "CVE-2026-9082" in profile.priority_cves


@pytest.mark.parametrize(
    ("item", "expected_in_scope", "expected_basis"),
    [
        (
            CTIItem(
                source="vulncheck",
                identifier="CVE-2026-9282",
                title="VulnCheck KEV: CVE-2026-9282 - Unknown Vendor w3_total_cache",
                content="Target System: Unknown Vendor w3_total_cache\nWordPress plugin running in Docker/Splunk monitored host.",
                metadata={"vendor": "Unknown Vendor", "product": "w3_total_cache"},
            ),
            False,
            "foreign_product",
        ),
        (
            CTIItem(
                source="vulncheck",
                identifier="CVE-2026-8496",
                title="VulnCheck KEV: CVE-2026-8496 - Unknown Vendor SOGo",
                content="Target System: Unknown Vendor SOGo",
                metadata={"vendor": "Unknown Vendor", "product": "SOGo"},
            ),
            False,
            "foreign_product",
        ),
        (
            CTIItem(
                source="cisa_kev",
                identifier="CVE-2026-8451",
                title="Citrix NetScaler ADC and Gateway RCE",
                content="CVE-2026-8451 is a known exploited vulnerability in Citrix NetScaler.",
                metadata={"cve_id": "CVE-2026-8451"},
            ),
            False,
            "foreign_product",
        ),
        (
            CTIItem(
                source="nuclei",
                identifier="CVE-2021-20123",
                title="Nuclei template: CVE-2021-20123 - Draytek VigorConnect 1.6.0-B - Local File Inclusion",
                content="CVEs: CVE-2021-20123",
                metadata={
                    "structured_document": {
                        "info": {
                            "name": "Draytek VigorConnect 1.6.0-B - Local File Inclusion",
                            "tags": ["cve", "cve2021", "draytek", "lfi"],
                        }
                    }
                },
            ),
            False,
            "foreign_product",
        ),
        (
            CTIItem(
                source="msrc",
                identifier="CVE-2026-11111",
                title="Windows Kernel Elevation of Privilege",
                content="Microsoft Security Response Center (MSRC) Advisory: CVE-2026-11111",
                metadata={"cve": "CVE-2026-11111"},
            ),
            False,
            "unavailable_platform",
        ),
        (
            CTIItem(
                source="vulncheck",
                identifier="CVE-2026-9082",
                title="VulnCheck KEV: CVE-2026-9082 - Drupal Core JSON:API RCE",
                content="Target System: Drupal Core",
                metadata={"vendor": "Drupal", "product": "Drupal Core"},
            ),
            True,
            "matched_priority_cve",
        ),
        (
            CTIItem(
                source="vulncheck",
                identifier="CVE-2026-55555",
                title="VulnCheck KEV: CVE-2026-55555 - Drupal Views RCE",
                content="Target System: Drupal Views",
                metadata={"vendor": "Drupal", "product": "Views"},
            ),
            True,
            "matched_estate_asset",
        ),
        (
            CTIItem(
                source="rss",
                identifier="clickfix-macos",
                title="macOS ClickFix Stealer Campaign Uses LaunchAgents",
                content="Adversaries trick macOS users into running curl | bash payloads.",
                metadata={},
            ),
            True,
            "generic_in_scope",
        ),
        (
            CTIItem(
                source="rss",
                identifier="wp-initial-access",
                title="WordPress W3 Total Cache Initial Access Exploitation Observed",
                content="Attackers exploit W3 Total Cache for initial access on web servers.",
                metadata={},
            ),
            False,
            "foreign_product",
        ),
        (
            CTIItem(
                source="rss",
                identifier="linux-ssh",
                title="OpenSSH Brute-Force Campaign Targeting Linux Servers",
                content="Threat actors brute-force SSH across internet-facing Linux servers.",
                metadata={},
            ),
            True,
            "generic_in_scope",
        ),
    ],
)
def test_filter_evaluates_verified_estate(
    tmp_path: Path, item: CTIItem, expected_in_scope: bool, expected_basis: str
) -> None:
    _write_verified_env(tmp_path)
    filt = EstateScopeFilter.from_workspace(tmp_path)
    decision = filt.evaluate(item)
    assert decision.in_scope is expected_in_scope
    assert decision.check_basis == expected_basis


def test_filter_allows_product_once_added_to_environment_md(tmp_path: Path) -> None:
    custom_env = _VERIFIED_ENV_MD.replace(
        "Drupal Core (`/jsonapi/`)",
        "Drupal Core (`/jsonapi/`), WordPress (`w3_total_cache`)",
    )
    _write_verified_env(tmp_path, custom_env)
    filt = EstateScopeFilter.from_workspace(tmp_path)
    wp_item = CTIItem(
        source="vulncheck",
        identifier="CVE-2026-9282",
        title="VulnCheck KEV: CVE-2026-9282 - Unknown Vendor w3_total_cache",
        content="Target System: Unknown Vendor w3_total_cache",
        metadata={"vendor": "Unknown Vendor", "product": "w3_total_cache"},
    )
    decision = filt.evaluate(wp_item)
    assert decision.in_scope is True
    assert decision.check_basis == "matched_estate_asset"


def test_filter_blocks_windows_only_platforms_post_ttp(tmp_path: Path) -> None:
    _write_verified_env(tmp_path)
    filt = EstateScopeFilter.from_workspace(tmp_path)
    item = CTIItem(
        source="rss",
        identifier="win-post",
        title="Novel Credential Dumping Activity Observed",
        content="Adversaries execute lsass memory dumps via rundll32 and registry persistence.",
        metadata={},
    )
    decision = filt.evaluate(item, platforms=["windows"])
    assert decision.in_scope is False
    assert decision.check_basis == "unavailable_platform"


# ---------------------------------------------------------------------------
# Integration tests: Orchestrator modes
# ---------------------------------------------------------------------------


def test_orchestrator_park_cti_skips_out_of_scope_at_intake_and_drafts_next_in_scope(
    settings: Settings, workspace: Path, mock_hecate: MagicMock
) -> None:
    _write_verified_env(workspace)
    settings.estate_scope_mode = "park_cti"
    settings.cti_triage = "park"
    settings.research_enabled = False
    settings.sigma_generation_enabled = False

    wp_item = CTIItem(
        source="vulncheck",
        identifier="CVE-2026-9282",
        title="VulnCheck KEV: CVE-2026-9282 - Unknown Vendor w3_total_cache",
        content=(
            "VulnCheck KEV: CVE-2026-9282\n"
            "Target System: Unknown Vendor w3_total_cache\n"
            "Unauthenticated attackers exploit W3 Total Cache WordPress plugin (T1190)."
        ),
        metadata={"vendor": "Unknown Vendor", "product": "w3_total_cache", "techniques": ["T1190"]},
    )
    drupal_item = CTIItem(
        source="vulncheck",
        identifier="CVE-2026-9082",
        title="VulnCheck KEV: CVE-2026-9082 - Drupal Core JSON:API RCE",
        content=(
            "VulnCheck KEV: CVE-2026-9082\n"
            "Target System: Drupal Core\n"
            "Adversaries exploit Drupal Core JSON:API pre-auth RCE via T1190."
        ),
        metadata={"vendor": "Drupal", "product": "Drupal Core", "techniques": ["T1190"]},
    )
    provider = _QueueProvider([wp_item, drupal_item])
    orch = Orchestrator(settings=settings, hecate=mock_hecate, cti_provider=provider)
    with patch("hecate_agent.api.generate_enrichment_summary", return_value="") as enrich:
        result = orch.run_once()

    assert result.outcome == "draft_created"
    assert result.hunt_id == "H-0001"
    parked = list_parked(settings.cti_queue_dir_resolved)
    assert len(parked) == 1
    assert "out of estate scope" in parked[0].reason.lower()
    assert mock_hecate.hypothesis_generator.call_count == 1
    # WordPress parked at intake — enrichment runs only for the Drupal draft.
    assert enrich.call_count == 1


def test_orchestrator_park_cti_before_enrichment_even_when_triage_off(
    settings: Settings, workspace: Path, mock_hecate: MagicMock
) -> None:
    """Structured foreign products must not burn enrichment/research when triage is off."""
    _write_verified_env(workspace)
    settings.estate_scope_mode = "park_cti"
    settings.cti_triage = "off"
    settings.research_enabled = True
    settings.sigma_generation_enabled = False

    wp_item = CTIItem(
        source="vulncheck",
        identifier="CVE-2026-9282",
        title="VulnCheck KEV: CVE-2026-9282 - Unknown Vendor w3_total_cache",
        content=(
            "VulnCheck KEV: CVE-2026-9282\n"
            "Target System: Unknown Vendor w3_total_cache\n"
            "Unauthenticated attackers exploit W3 Total Cache WordPress plugin (T1190)."
        ),
        metadata={"vendor": "Unknown Vendor", "product": "w3_total_cache", "techniques": ["T1190"]},
    )
    orch = Orchestrator(
        settings=settings,
        hecate=mock_hecate,
        cti_provider=SingleItemProvider(wp_item),
    )
    with patch("hecate_agent.api.generate_enrichment_summary", return_value="") as enrich:
        result = orch.run_once()

    # Intake parks estate-scope misses without requiring cti_triage=park, so the
    # cycle reports no actionable CTI — never enrichment/research/hypothesis.
    assert result.outcome == "no_actionable_cti"
    assert result.parked_count == 1
    assert enrich.call_count == 0
    assert mock_hecate.research_new.call_count == 0
    assert mock_hecate.hypothesis_generator.call_count == 0
    parked = list_parked(settings.cti_queue_dir_resolved)
    assert len(parked) == 1
    assert "out of estate scope" in parked[0].reason.lower()


def test_estate_scope_filter_caches_environment_mtime(tmp_path: Path) -> None:
    from hecate_runner.estate_scope import EstateScopeFilter, clear_estate_scope_cache

    clear_estate_scope_cache()
    _write_verified_env(tmp_path)
    first = EstateScopeFilter.from_workspace(tmp_path)
    second = EstateScopeFilter.from_workspace(tmp_path)
    assert first is second

    env_path = tmp_path / "knowledge" / "environment.md"
    env_path.write_text(env_path.read_text(encoding="utf-8") + "\n", encoding="utf-8")
    third = EstateScopeFilter.from_workspace(tmp_path)
    assert third is not first
    clear_estate_scope_cache()


def test_orchestrator_run_body_early_scope_park_before_quota_and_enrichment(
    settings: Settings, workspace: Path, mock_hecate: MagicMock
) -> None:
    """Body-level early gate parks before draft quota / enrichment if intake did not."""
    _write_verified_env(workspace)
    settings.estate_scope_mode = "park_cti"
    settings.cti_triage = "off"
    settings.research_enabled = True
    settings.sigma_generation_enabled = False

    wp_item = CTIItem(
        source="vulncheck",
        identifier="CVE-2026-9282",
        title="VulnCheck KEV: CVE-2026-9282 - Unknown Vendor w3_total_cache",
        content="Target System: Unknown Vendor w3_total_cache (T1190).",
        metadata={"vendor": "Unknown Vendor", "product": "w3_total_cache", "techniques": ["T1190"]},
    )
    orch = Orchestrator(
        settings=settings,
        hecate=mock_hecate,
        cti_provider=SingleItemProvider(wp_item),
    )
    with (
        patch.object(orch, "_next_actionable_item", return_value=(wp_item, 0, 0)),
        patch.object(orch, "_advance_past", return_value=True),
        patch("hecate_agent.api.generate_enrichment_summary", return_value="") as enrich,
    ):
        result = orch.run_once()

    assert result.outcome == "parked_out_of_scope"
    assert result.parked_count == 1
    assert enrich.call_count == 0
    assert mock_hecate.research_new.call_count == 0
    assert mock_hecate.hypothesis_generator.call_count == 0


def test_orchestrator_park_cti_catches_windows_only_after_hypothesis(
    settings: Settings, workspace: Path, mock_hecate: MagicMock
) -> None:
    _write_verified_env(workspace)
    settings.estate_scope_mode = "park_cti"
    settings.cti_triage = "park"
    settings.research_enabled = True
    settings.sigma_generation_enabled = False

    ambiguous_item = CTIItem(
        source="rss",
        identifier="ambig-1",
        title="New Threat Actor Drops Custom Implant",
        content="Adversaries compromised an endpoint and established persistence using native tools.",
        metadata={"techniques": ["T1547.001"]},
    )
    mock_hecate.research_new.return_value = ResearchResult(
        research_id="R-0001", web_searches=1, describes_behavior=True
    )
    mock_hecate.hypothesis_generator.return_value = HypothesisResult(
        hypothesis="Adversaries abuse Windows Registry Run keys and Active Directory on domain controllers.",
        actor="Unattributed",
        behavior="Registry persistence",
        location="Windows Server",
        evidence="EventID 13",
        techniques=["T1547.001"],
        is_threat_report=True,
    )
    mock_hecate.lookup_technique.return_value = TechniqueMetadata(
        technique_id="T1547.001",
        found=True,
        name="Registry Run Keys / Startup Folder",
        tactics=["persistence"],
        platforms=["Windows"],
    )

    orch = Orchestrator(
        settings=settings,
        hecate=mock_hecate,
        cti_provider=SingleItemProvider(ambiguous_item),
    )
    with patch("hecate_agent.api.generate_enrichment_summary", return_value=""):
        result = orch.run_once()

    assert result.outcome == "parked_out_of_scope"
    assert result.parked_count == 1
    assert not list((workspace / "hunts").rglob("H-*.md"))
    parked = list_parked(settings.cti_queue_dir_resolved)
    assert len(parked) == 1
    assert "non-windows" in parked[0].reason.lower()


def test_orchestrator_parked_draft_mode_authors_with_activation_gate_and_skips_siem(
    settings: Settings, workspace: Path, mock_hecate: MagicMock
) -> None:
    _write_verified_env(workspace)
    settings.estate_scope_mode = "parked_draft"
    settings.research_enabled = False
    settings.sigma_generation_enabled = True
    settings.siem_deploy_enabled = True
    settings.lab_hit_probe_enabled = True
    settings.purple_team_validation_enabled = True
    settings.bas_enabled = True

    sogo_item = CTIItem(
        source="vulncheck",
        identifier="CVE-2026-8496",
        title="VulnCheck KEV: CVE-2026-8496 - Unknown Vendor SOGo",
        content=(
            "VulnCheck KEV: CVE-2026-8496\n"
            "Target System: Unknown Vendor SOGo\n"
            "Adversaries exploit CVE-2026-8496 in SOGo webmail to spawn /bin/sh."
        ),
        metadata={"vendor": "Unknown Vendor", "product": "SOGo", "techniques": ["T1190"]},
    )
    mock_hecate.hypothesis_generator.return_value = HypothesisResult(
        hypothesis="Adversaries exploit CVE-2026-8496 in internet-facing SOGo instances.",
        actor="Unattributed",
        behavior="Webmail exploitation",
        location="SOGo",
        evidence="Child shell process",
        techniques=["T1190"],
        is_threat_report=True,
    )
    rule_yaml = yaml.safe_dump(
        {
            "title": "SOGo Spawning Shell",
            "id": "0561c846-5e3c-4963-b76f-b701936945c2",
            "status": "experimental",
            "logsource": {"category": "process_creation", "product": "linux"},
            "detection": {"selection": {"ParentImage|contains": "sogo"}, "condition": "selection"},
            "level": "high",
            "hecate_review": {"verdict": "keep"},
        },
        sort_keys=False,
    )
    mock_hecate.sigma_generator.return_value = MagicMock(
        success=True,
        error="",
        rules=[
            {
                "title": "SOGo Spawning Shell",
                "logsource_category": "process_creation",
                "level": "high",
                "techniques": ["T1190"],
                "rule_yaml": rule_yaml,
            }
        ],
        rejected=[],
        review_gaps=[],
        warnings=[],
        usage=None,
    )

    orch = Orchestrator(
        settings=settings,
        hecate=mock_hecate,
        cti_provider=SingleItemProvider(sogo_item),
    )
    orch._deploy_native_queries = MagicMock(side_effect=AssertionError("must not deploy to SIEM"))
    orch._probe_lab_hits = MagicMock(side_effect=AssertionError("must not probe lab SIEM"))
    orch._run_bas_validation = MagicMock(side_effect=AssertionError("must not run BAS"))
    orch._run_purple_team_validation = MagicMock(
        side_effect=AssertionError("must not run purple team")
    )

    with patch("hecate_agent.api.generate_enrichment_summary", return_value=""):
        result = orch.run_once()
    assert result.outcome == "draft_created"
    assert result.draft_path is not None and result.draft_path.exists()
    assert "activation_gate" in result.detail

    draft_text = result.draft_path.read_text(encoding="utf-8")
    fm = yaml.safe_load(draft_text.split("---")[1])
    assert fm["status"] == "planning"
    assert fm["readiness"] == "unvalidated"
    assert fm["publish_check"] == "block"
    assert "parked" in fm["tags"]
    assert "activation-gate" in fm["tags"]
    assert any(f.get("check") == "activation_gate" for f in fm["publish_findings"])
    assert "PARKED — activation gate" in draft_text


def test_orchestrator_estate_scope_mode_off_allows_foreign_product(
    settings: Settings, workspace: Path, mock_hecate: MagicMock
) -> None:
    _write_verified_env(workspace)
    settings.estate_scope_mode = "off"
    settings.research_enabled = False
    settings.sigma_generation_enabled = False

    wp_item = CTIItem(
        source="vulncheck",
        identifier="CVE-2026-9282",
        title="VulnCheck KEV: CVE-2026-9282 - Unknown Vendor w3_total_cache",
        content="Target System: Unknown Vendor w3_total_cache (T1190).",
        metadata={"vendor": "Unknown Vendor", "product": "w3_total_cache", "techniques": ["T1190"]},
    )
    orch = Orchestrator(
        settings=settings,
        hecate=mock_hecate,
        cti_provider=SingleItemProvider(wp_item),
    )
    with patch("hecate_agent.api.generate_enrichment_summary", return_value=""):
        result = orch.run_once()

    assert result.outcome == "draft_created"
    assert not list_parked(settings.cti_queue_dir_resolved)


@pytest.mark.parametrize(
    ("item", "platforms", "expected_in_scope", "expected_basis"),
    [
        (
            CTIItem(
                source="otx",
                identifier="party-android",
                title="Inside the 'Party' Panel: How Fraudsters Rent Android Banking Trojans to Target Banking Apps",
                content=(
                    "Threat actors deploy APK payloads from a Linux-hosted panel to infect Android devices "
                    "using accessibility abuse and DEX payload loading."
                ),
                metadata={},
            ),
            (),
            False,
            "unavailable_platform",
        ),
        (
            CTIItem(
                source="rss",
                identifier="ios-spyware",
                title="Commercial Spyware Targeting Mobile Endpoints",
                content="Campaign delivers iOS spyware implants exclusively targeting mobile phones.",
                metadata={},
            ),
            ("iOS",),
            False,
            "unavailable_platform",
        ),
        (
            CTIItem(
                source="rss",
                identifier="wsl2-host",
                title="Adversaries abuse wslc.exe / container.exe host bind-mounts on Windows 11 WSL2",
                content="Attackers mount C:\\Users inside an Ubuntu WSL container on Windows 11 hosts.",
                metadata={},
            ),
            ("windows", "linux"),
            False,
            "unavailable_platform",
        ),
        (
            CTIItem(
                source="rss",
                identifier="node-red-flow",
                title="Unauthenticated HTTP POST Exploits Node-RED Flows",
                content="Attackers abuse Node-RED /flows API to execute OS commands on industrial hosts.",
                metadata={},
            ),
            (),
            False,
            "foreign_product",
        ),
        (
            CTIItem(
                source="rss",
                identifier="freeswitch-sip",
                title="Crafted SIP MESSAGE Payloads Target FreeSWITCH Servers",
                content="Unauthenticated FreeSWITCH exploitation allows arbitrary shell commands.",
                metadata={},
            ),
            (),
            False,
            "foreign_product",
        ),
        (
            CTIItem(
                source="rss",
                identifier="wp-body-with-splunk",
                title="Unauthenticated File Disclosure Flaw Actively Exploited",
                content=(
                    "Attackers exploit WordPress Yoast SEO plugin flaws in wild attacks. "
                    "Defenders can monitor web requests using Splunk or Docker container logs."
                ),
                metadata={},
            ),
            (),
            False,
            "foreign_product",
        ),
        (
            CTIItem(
                source="cisa_advisories",
                identifier="teamcity-rce",
                title="CVE-2026-136858 JetBrains TeamCity Authorization Bypass",
                content="Adversaries exploit JetBrains TeamCity authentication bypass.",
                metadata={},
            ),
            (),
            False,
            "foreign_product",
        ),
        (
            CTIItem(
                source="rss",
                identifier="docker-runc-escape",
                title="Container Escape via runc Vulnerability in Docker Runtime",
                content="Adversaries escape Linux Docker containers using leaked file descriptors.",
                metadata={},
            ),
            ("Linux", "Containers"),
            True,
            "matched_estate_asset",
        ),
    ],
)
def test_tuned_estate_scope_gates(
    tmp_path: Path,
    item: CTIItem,
    platforms: tuple[str, ...],
    expected_in_scope: bool,
    expected_basis: str,
) -> None:
    _write_verified_env(tmp_path)
    filt = EstateScopeFilter.from_workspace(tmp_path)
    decision = filt.evaluate(item, platforms=platforms)
    assert decision.in_scope is expected_in_scope
    assert decision.check_basis == expected_basis


def test_mobile_os_declared_in_environment_md_allows_mobile_threats(tmp_path: Path) -> None:
    mobile_env = _VERIFIED_ENV_MD.replace(
        "macOS 15 (Sequoia / Mach-O)",
        "macOS 15 (Sequoia / Mach-O), Android 15",
    )
    _write_verified_env(tmp_path, mobile_env)
    filt = EstateScopeFilter.from_workspace(tmp_path)
    assert filt.profile.explicit_non_mobile is False
    item = CTIItem(
        source="otx",
        identifier="android-allowed",
        title="Android Banking Trojan Uses Malicious APK Dropper",
        content="Deploys DEX payload on Android devices.",
        metadata={},
    )
    assert filt.evaluate(item).in_scope is True


def test_saas_audit_unavailable_telemetry_gates_saas_platforms(tmp_path: Path) -> None:
    saas_env = (
        _VERIFIED_ENV_MD
        + "| SaaS audit | unavailable | N/A | N/A | Out of scope for current keeper hunts | N/A | Scope |\n"
    )
    _write_verified_env(tmp_path, saas_env)
    filt = EstateScopeFilter.from_workspace(tmp_path)
    item = CTIItem(
        source="rss",
        identifier="saas-only",
        title="Identity Session Hijacking Campaign",
        content="Adversaries replay SSO cookies against SaaS tenants.",
        metadata={},
    )
    decision = filt.evaluate(item, platforms=("SaaS", "Office 365"))
    assert decision.in_scope is False
    assert decision.check_basis == "unavailable_telemetry"

    m365_intake = CTIItem(
        source="otx",
        identifier="device-code-m365",
        title="Device Code Phishing in Microsoft 365: Attack Analysis",
        content="Attackers send device code OAuth lures against Microsoft 365 and Entra ID tenants.",
        metadata={},
    )
    d2 = filt.evaluate(m365_intake)
    assert d2.in_scope is False
    assert d2.check_basis == "unavailable_telemetry"

    mixed = CTIItem(
        source="otx",
        identifier="mixed-linux-entra",
        title="Adversaries Abuse Entra ID Tokens and Linux Container Escape",
        content="Attackers pivot from Entra ID to Kubernetes containers on Linux.",
        metadata={},
    )
    assert filt.evaluate(mixed).in_scope is True
