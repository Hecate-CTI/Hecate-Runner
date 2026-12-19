"""Tests for smarter CTI triage and enrichment improvements:

1. Separate indicator-sweep quota and spacing from behavioral draft quota.
2. Behavioral pivoting from VirusTotal sandbox behavior graphs on indicator dumps.
3. Pre-research commentary/marketing classifier for cloud threat & feed prose.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock

import pytest
from typer.testing import CliRunner

from hecate_runner import cli
from hecate_runner.config import Settings
from hecate_runner.cti import CTIItem, CTIProvider
from hecate_runner.cti.cloud_threat import CloudThreatProvider
from hecate_runner.cti.multi import MultiProvider
from hecate_runner.cti_triage import triage
from hecate_runner.hecate_client import SigmaResult, TechniqueMetadata
from hecate_runner.indicator_sweep import vt_behavior_pivot
from hecate_runner.orchestrator import Orchestrator, RunResult
from hecate_runner.state import OrchestratorState

_SAMPLE_HASH = "a" * 64


class _StubProvider(CTIProvider):
    def __init__(self, provider_name: str, items: list[CTIItem]) -> None:
        self.name = provider_name
        self._items = list(items)
        self.acked: list[CTIItem] = []

    def next_item(self) -> CTIItem | None:
        return self._items[0] if self._items else None

    def acknowledge(self, item: CTIItem) -> None:
        self.acked.append(item)
        if self._items and self._items[0] is item:
            self._items.pop(0)


def _sweep_item(
    source: str = "abuse_ch", identifier: str = "ioc-1", hash_char: str = "a"
) -> CTIItem:
    digests = [hash_char * 64, (hash_char * 63) + "1", (hash_char * 63) + "2"]
    bullets = "\n".join(f"- {d}" for d in digests)
    return CTIItem(
        content=(
            f"ThreatFox daily indicators ({source}).\n"
            f"Indicators (3 total): sha256-hash (3)\n"
            f"{bullets}"
        ),
        source=source,
        identifier=identifier,
        metadata={
            "evidence_profile": "sample_metadata",
            "indicators": {"sha256": digests},
        },
        title=f"ThreatFox IOC Batch {identifier}",
    )


def _narrative_item(source: str = "rss", identifier: str = "story-1") -> CTIItem:
    return CTIItem(
        content=(
            "APT29 deployed a PowerShell stager via scheduled task schtasks.exe to "
            "dump credentials using rundll32.exe on Windows Server 2022 hosts."
        ),
        source=source,
        identifier=identifier,
        metadata={"techniques": ["T1059.001"]},
        title="APT29 Uses Scheduled Tasks to Deploy PowerShell Stager",
    )


# ---------------------------------------------------------------------------
# 1. Separate indicator-sweep quota & spacing + MultiProvider deferral
# ---------------------------------------------------------------------------


def test_indicator_sweeps_do_not_consume_behavioral_draft_quota(
    settings: Settings, mock_hecate: MagicMock
) -> None:
    """Raw hash sweeps track sweeps_today, leaving behavioral drafts_today untouched."""
    settings = settings.model_copy(
        update={
            "max_drafts_per_day": 2,
            "max_indicator_sweeps_per_day": 2,
            "min_hours_between_drafts": 6.0,
            "min_hours_between_sweeps": 0.0,
            "sigma_generation_enabled": False,
            "vt_behavior_enrichment": False,
        }
    )
    provider = _StubProvider(
        "abuse_ch",
        [
            _sweep_item(identifier="hash-1", hash_char="a"),
            _sweep_item(identifier="hash-2", hash_char="b"),
        ],
    )
    orch = Orchestrator(settings=settings, hecate=mock_hecate, cti_provider=provider)

    first = orch.run_once()
    second = orch.run_once()
    assert first.outcome == "draft_created"
    assert second.outcome == "draft_created"

    state = OrchestratorState.load(settings.state_file)
    assert state.sweeps_today == 2
    assert state.drafts_today == 0
    assert state.total_sweeps_ever == 2
    assert state.total_drafts_ever == 0
    assert state.last_sweep_iso != ""
    assert state.last_draft_iso == ""


def test_sweep_cap_defers_hash_feed_so_behavioral_cti_proceeds(
    settings: Settings, mock_hecate: MagicMock, tmp_path: Path
) -> None:
    """When sweep quota is exhausted, MultiProvider.defer unblocks narrative feeds."""
    settings = settings.model_copy(
        update={
            "max_drafts_per_day": 2,
            "max_indicator_sweeps_per_day": 1,
            "min_hours_between_drafts": 6.0,
            "min_hours_between_sweeps": 0.0,
            "sigma_generation_enabled": False,
            "vt_behavior_enrichment": False,
        }
    )
    abuse = _StubProvider(
        "abuse_ch",
        [
            _sweep_item("abuse_ch", "hash-1", "a"),
            _sweep_item("abuse_ch", "hash-2", "b"),
        ],
    )
    rss = _StubProvider("rss", [_narrative_item("rss", "story-1")])
    multi = MultiProvider(
        [abuse, rss],
        cursor_file=tmp_path / "cursor.json",
        priority_tiers=True,
        empty_ttl_sec=0.0,
    )
    orch = Orchestrator(settings=settings, hecate=mock_hecate, cti_provider=multi)

    # Cycle 1: sweep #1 (hash-1) succeeds using sweep slot 1/1.
    r1 = orch.run_once()
    assert r1.outcome == "draft_created"
    assert len(abuse.acked) == 1

    # Cycle 2: abuse_ch hits sweep cap (1/1) -> returns sweep_quota_reached and defers hash-2.
    r2 = orch.run_once()
    assert r2.outcome == "sweep_quota_reached"
    assert r2.ok is True
    assert len(abuse._items) == 1  # deferred item remains unconsumed in abuse_ch

    # Cycle 3: abuse_ch is deferred so rss behavioral report runs using draft slot 1/2.
    r3 = orch.run_once()
    assert r3.outcome == "draft_created"
    assert len(rss.acked) == 1

    state = OrchestratorState.load(settings.state_file)
    assert state.sweeps_today == 1
    assert state.drafts_today == 1


def test_sweep_failure_refunds_sweep_slot_not_draft_slot(
    settings: Settings, mock_hecate: MagicMock
) -> None:
    settings = settings.model_copy(
        update={
            "max_drafts_per_day": 2,
            "max_indicator_sweeps_per_day": 3,
            "min_hours_between_sweeps": 0.0,
            "sigma_generation_enabled": False,
            "vt_behavior_enrichment": False,
        }
    )
    state = OrchestratorState(date=datetime.now(UTC).strftime("%Y-%m-%d"), drafts_today=1)
    state.save(settings.state_file)

    provider = _StubProvider("abuse_ch", [_sweep_item("abuse_ch", "hash-err", "c")])
    orch = Orchestrator(settings=settings, hecate=mock_hecate, cti_provider=provider)
    with pytest.MonkeyPatch.context() as mp:
        mp.setattr(
            "hecate_runner.orchestrator.write_draft",
            lambda *_args, **_kwargs: (_ for _ in ()).throw(OSError("disk full")),
        )
        res = orch.run_once()

    assert res.outcome == "write_error"
    final = OrchestratorState.load(settings.state_file)
    assert final.drafts_today == 1
    assert final.sweeps_today == 0


def test_sweep_spacing_independent_from_draft_spacing() -> None:
    now = datetime.now(UTC)
    state = OrchestratorState(
        last_draft_iso=(now - timedelta(minutes=10)).isoformat(),
        last_sweep_iso=(now - timedelta(hours=2)).isoformat(),
    )
    assert state.check_spacing(6.0)[0] is False
    assert state.check_sweep_spacing(0.25)[0] is True


def test_daemon_sweep_quota_reached_polls_on_effective_interval(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Daemon must NOT sleep until UTC midnight when only sweep quota is full."""
    slept: list[float] = []
    runner = CliRunner()
    ws = tmp_path / "ws"
    (ws / ".venv" / "bin").mkdir(parents=True)
    bin_path = ws / ".venv" / "bin" / "hecate-agent"
    bin_path.write_text("#!/bin/sh\nexit 0\n")
    bin_path.chmod(0o755)
    monkeypatch.setenv("HECATE_WORKSPACE", str(ws))

    class FakeOrch:
        def run_once(self, dry_run: bool = False) -> RunResult:
            return RunResult(outcome="sweep_quota_reached", detail="5/5")

    monkeypatch.setattr(
        "hecate_runner.integration_checks.start_health_refresh", lambda *_a, **_kw: None
    )
    monkeypatch.setattr(cli, "build_default_orchestrator", lambda s, ignore_quota=False: FakeOrch())
    monkeypatch.setattr(
        "threading.Event.wait",
        lambda self, timeout=None: slept.append(timeout) if timeout is not None else None,
    )

    result = runner.invoke(cli.app, ["daemon", "--max-cycles", "2", "--interval", "45"])
    assert result.exit_code == 0
    assert slept == [45.0]


# ---------------------------------------------------------------------------
# 2. Behavioral pivoting from VirusTotal sandbox behavior graphs
# ---------------------------------------------------------------------------


def test_vt_behavior_pivot_extracts_techniques_platform_and_observables() -> None:
    item = _sweep_item("malwarebazaar", "mb-1")
    item.metadata["vt_behavior_graphs"] = [
        {
            "sample_hash": _SAMPLE_HASH,
            "graph": {
                "tags": ["PE32", "DETECT_DEBUG_ENVIRONMENT"],
                "mitre_techniques": [
                    {"id": "T1059.001", "name": "PowerShell"},
                    {"id": "T1055", "name": "Process Injection"},
                ],
                "contacted_ips": ["198.51.100.44"],
                "contacted_domains": ["c2.example.invalid"],
                "dropped_files": [r"C:\Users\Public\payload.dll"],
            },
        }
    ]

    facts = {
        "T1059.001": TechniqueMetadata(
            technique_id="T1059.001",
            found=True,
            name="PowerShell",
            tactics=["Execution"],
            platforms=["Windows"],
        ),
        "T1055": TechniqueMetadata(
            technique_id="T1055",
            found=True,
            name="Process Injection",
            tactics=["Defense Evasion", "Privilege Escalation"],
            platforms=["Windows", "Linux"],
        ),
    }
    pivot = vt_behavior_pivot(
        item,
        indicator_types=["sha256"],
        lookup_fn=lambda tid: facts.get(tid),
    )
    assert pivot is not None
    assert pivot.techniques == ["T1059.001", "T1055"]
    assert pivot.platforms == ["Windows"]
    assert "Execution" in pivot.tactics
    assert "198.51.100.44" in pivot.observables
    assert "c2.example.invalid" in pivot.observables
    assert "payload.dll" in pivot.observables
    assert "Sandbox Execution Context" in pivot.context_text
    assert "T1059.001 (PowerShell)" in pivot.context_text


def test_orchestrator_vt_pivot_promotes_behavioral_sigma_without_mutating_metadata(
    settings: Settings, mock_hecate: MagicMock, monkeypatch: pytest.MonkeyPatch
) -> None:
    """H-0050 pattern: VT graph promotes behavioral Sigma inputs while preserving item.metadata."""
    vt_stub = "-".join(("unit", "test", "vt"))
    settings = settings.model_copy(
        update={
            "vt_behavior_enrichment": True,
            "sigma_generation_enabled": True,
            "sigma_review_enabled": False,
            "auto_deploy_sigma": False,
            "source_evidence_enabled": False,
            "min_hours_between_sweeps": 0.0,
        }
    )
    monkeypatch.setattr(settings, "vt_api_key", vt_stub)
    item = CTIItem(
        content=(
            "ThreatFox daily indicators (abuse_ch).\n"
            "Indicators (1 total): sha256-hash (1)\n"
            f"- {_SAMPLE_HASH}"
        ),
        source="abuse_ch",
        identifier="H-0050-like",
        metadata={
            "evidence_profile": "sample_metadata",
            "indicators": {"sha256": [_SAMPLE_HASH]},
        },
        title="ThreatFox IOC Batch H-0050-like",
    )
    provider = _StubProvider("abuse_ch", [item])

    graph = {
        "tags": ["PE64", "RUNS_WMI"],
        "mitre_techniques": [
            {"id": "T1059.001", "name": "PowerShell"},
            {"id": "T1047", "name": "Windows Management Instrumentation"},
        ],
        "contacted_ips": ["203.0.113.77"],
        "contacted_domains": ["beacon.example.invalid"],
        "dropped_files": [r"C:\Temp\dropper.exe"],
    }
    monkeypatch.setattr("hecate_agent.api.extract_vt_behavior_graph", lambda _: graph)
    monkeypatch.setattr(
        mock_hecate,
        "lookup_technique",
        lambda tid, timeout_sec=None: TechniqueMetadata(
            technique_id=tid,
            found=True,
            name="PowerShell" if tid == "T1059.001" else "WMI",
            tactics=["Execution"],
            platforms=["Windows"],
        ),
    )

    sigma_payloads: list[dict[str, Any]] = []

    def _capture_sigma(
        payload: dict[str, Any], out_dir: Path, timeout_sec: int | None = None
    ) -> SigmaResult:
        sigma_payloads.append(payload)
        return SigmaResult(
            success=True,
            rules=[
                {
                    "title": "PowerShell Execution Following Sample Drop",
                    "logsource_category": "process_creation",
                    "level": "high",
                    "techniques": ["T1059.001"],
                    "rule_yaml": (
                        "title: PowerShell Execution Following Sample Drop\n"
                        "logsource:\n  category: process_creation\n  product: windows\n"
                        "detection:\n  selection:\n    Image|endswith: '\\powershell.exe'\n"
                        "  condition: selection\n"
                    ),
                }
            ],
        )

    mock_hecate.sigma_generator.side_effect = _capture_sigma

    orch = Orchestrator(settings=settings, hecate=mock_hecate, cti_provider=provider)
    result = orch.run_once()

    assert result.outcome == "draft_created"
    assert len(sigma_payloads) == 1
    payload = sigma_payloads[0]
    assert payload["techniques"] == ["T1059.001", "T1047"]
    assert payload["platforms"] == ["Windows"]
    assert "203.0.113.77" in payload["observables"]
    assert "dropper.exe" in payload["observables"]
    assert "VirusTotal Behavioral Pivot" in payload["threat_intel"]

    # Source metadata preservation invariant must still hold.
    assert "techniques" not in item.metadata
    assert item.metadata["indicators"]["sha256"] == [_SAMPLE_HASH]
    assert "203.0.113.77" not in item.metadata["indicators"].get("ipv4", [])
    assert "beacon.example.invalid" not in item.metadata["indicators"].get("domain", [])
    assert result.draft_path is not None
    draft_text = result.draft_path.read_text(encoding="utf-8")
    assert "T1059.001" in draft_text
    assert "PowerShell Execution Following Sample Drop" in draft_text
    assert "UNSUPPORTED" not in draft_text


# ---------------------------------------------------------------------------
# 3. Pre-research classifier: park commentary before research/LLM spend
# ---------------------------------------------------------------------------


def test_cloud_threat_flags_synthetic_fallback_only_when_empty(tmp_path: Path) -> None:
    rss_xml = """<?xml version="1.0" encoding="UTF-8"?>
<rss version="2.0"><channel><title>Wiz Blog</title>
<item>
  <title>Wiz at Re:Invent 2025: Building Better Cloud Teams</title>
  <link>https://www.wiz.io/blog/wiz-reinvent</link>
  <description>Join our engineers and executives to explore product roadmaps, panel schedules, and booth demos for cloud architecture modernization across modern enterprises worldwide.</description>
</item>
<item>
  <title>LUCR-3 Abuse of IAM PassRole</title>
  <link>https://www.wiz.io/blog/lucr-3</link>
  <description>Threat actor abused iam:PassRole against AWS EC2 instances to escalate privileges and access metadata services.</description>
</item>
</channel></rss>"""

    provider = CloudThreatProvider(
        cursor_file=tmp_path / "cloud_cursor.json",
        feed_urls=["https://www.wiz.io/blog/rss"],
        max_entry_age_days=0,
    )
    provider._fetch_feed = lambda url: rss_xml  # type: ignore[method-assign]
    promo = provider.next_item()
    assert promo is not None
    provider.acknowledge(promo)
    advisory = provider.next_item()
    assert advisory is not None
    assert promo.metadata["synthetic_fallback_technique"] is True
    assert promo.metadata["techniques"] == []
    assert "T1078.004" not in promo.content
    assert triage(promo).park is True

    assert advisory.metadata["synthetic_fallback_technique"] is False
    assert triage(advisory).park is False


@pytest.mark.parametrize(
    ("title", "body"),
    [
        (
            "Cloud Threat Intel: Wiz at Re:Invent",
            "Join our booth team for executive roundtables and cloud modernization panels throughout the week in Las Vegas with product leaders and customer success stories.",
        ),
        (
            "Cloud Threat Intel: Sensor X Enters Public Preview for Cloud Workloads",
            "Customers can now evaluate our newly unified cloud posture dashboard during public preview across global regions with streamlined onboarding workflows and simplified compliance scoring metrics.",
        ),
        (
            "Cloud Threat Intel: Strengthening Enterprise Resilience in Digital Transformation",
            (
                "Modern security teams face growing complexity across cloud environments "
                "when coordinating governance workflows, executive stakeholders, compliance "
                "reporting frameworks, and developer productivity initiatives across large "
                "distributed organizations over extended planning horizons, quarterly budget "
                "cycles, operating reviews, architecture boards, and cross-functional steering committees."
            ),
        ),
    ],
)
def test_prefixed_vendor_commentary_and_synthetic_fallback_parked_pre_research(
    title: str, body: str
) -> None:
    item = CTIItem(
        source="cloud_threat",
        title=title,
        content=(
            f"Cloud Threat Intelligence: {title.removeprefix('Cloud Threat Intel: ')}\n"
            "Feed Source: https://www.wiz.io/blog/rss\n"
            f"Executive Summary: {body}\n"
            "MITRE ATT&CK Techniques: T1078.004"
        ),
        metadata={
            "source": "cloud_threat",
            "evidence_profile": "cloud_telemetry",
            "cves": [],
            "iam_actions": [],
            "k8s_terms": [],
            "techniques": ["T1078.004"],
        },
    )
    verdict = triage(item)
    assert verdict.park is True


def test_real_cloud_threat_items_never_parked() -> None:
    real_item = CTIItem(
        source="cloud_threat",
        title="Cloud Threat Intel: LUCR-3 Exploit Chain Uses CVE-2026-103505",
        content=(
            "Cloud Threat Intelligence: LUCR-3 Exploit Chain Uses CVE-2026-103505\n"
            "Feed Source: https://www.wiz.io/blog/rss\n"
            "Associated CVEs: CVE-2026-103505\n"
            "Observed Cloud IAM Operations: iam:PassRole\n"
            "Executive Summary: LUCR-3 exploited CVE-2026-103505 and abused iam:PassRole to establish persistence.\n"
            "MITRE ATT&CK Techniques: T1078.004, T1190"
        ),
        metadata={
            "source": "cloud_threat",
            "evidence_profile": "cloud_telemetry",
            "cves": ["CVE-2026-103505"],
            "iam_actions": ["iam:PassRole"],
            "k8s_terms": [],
            "techniques": ["T1078.004", "T1190"],
            "synthetic_fallback_technique": False,
            "indicators": {"cve": ["CVE-2026-103505"]},
        },
    )
    assert triage(real_item).park is False
