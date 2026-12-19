"""Pressure and regression tests for smarter CTI triage, sweep quotas, and VT pivoting."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest.mock import MagicMock

import pytest

from hecate_runner.config import Settings
from hecate_runner.cti import CTIItem, CTIProvider
from hecate_runner.cti.cloud_threat import CloudThreatProvider
from hecate_runner.cti.multi import MultiProvider
from hecate_runner.cti_triage import triage
from hecate_runner.hecate_client import TechniqueMetadata
from hecate_runner.indicator_sweep import vt_behavior_pivot
from hecate_runner.orchestrator import Orchestrator
from hecate_runner.state import OrchestratorState


class _QueueStub(CTIProvider):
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


def _sweep_item(identifier: str = "ioc-1", hash_char: str = "a") -> CTIItem:
    digests = [hash_char * 64, (hash_char * 63) + "1", (hash_char * 63) + "2"]
    bullets = "\n".join(f"- {d}" for d in digests)
    return CTIItem(
        content=f"MalwareBazaar daily indicators.\nIndicators (3 total): sha256-hash (3)\n{bullets}",
        source="abuse_ch",
        identifier=identifier,
        metadata={"evidence_profile": "sample_metadata", "indicators": {"sha256": digests}},
        title=f"Abuse.ch Batch {identifier}",
    )


def _narrative_item(identifier: str = "story-1") -> CTIItem:
    return CTIItem(
        content="APT29 executed rundll32.exe and powershell.exe via scheduled tasks on Windows Server 2022.",
        source="rss",
        identifier=identifier,
        metadata={"techniques": ["T1059.001"]},
        title="APT29 Scheduled Task PowerShell Loader",
    )


# ---------------------------------------------------------------------------
# 1. Pre-reservation crash must never leak an earlier hunt's quota
# ---------------------------------------------------------------------------


def test_pre_reservation_exception_does_not_steal_earlier_draft_quota(
    settings: Settings, mock_hecate: MagicMock
) -> None:
    state = OrchestratorState(
        date=datetime.now(UTC).strftime("%Y-%m-%d"),
        drafts_today=1,
        sweeps_today=1,
        total_drafts_ever=5,
        total_sweeps_ever=4,
    )
    state.save(settings.state_file)

    failing_cti = MagicMock(spec=CTIProvider)
    failing_cti.next_item.side_effect = RuntimeError("transient CTI outage")

    orch = Orchestrator(settings=settings, hecate=mock_hecate, cti_provider=failing_cti)
    result = orch.run_once()

    assert result.outcome == "error"
    reloaded = OrchestratorState.load(settings.state_file)
    assert reloaded.drafts_today == 1
    assert reloaded.total_drafts_ever == 5
    assert reloaded.sweeps_today == 1
    assert reloaded.total_sweeps_ever == 4


# ---------------------------------------------------------------------------
# 2. Sweep quota/spacing deferral outlasts normal daemon poll intervals (600s+)
# ---------------------------------------------------------------------------


def test_sweep_quota_deferral_survives_ten_minute_poll_interval(
    settings: Settings, mock_hecate: MagicMock, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """When sweep quota hits, deferral must outlast a 600s daemon poll interval."""
    now_clock = [1_700_000_000.0]
    monkeypatch.setattr("hecate_runner.cti.multi.time.time", lambda: now_clock[0])

    settings = settings.model_copy(
        update={
            "max_drafts_per_day": 2,
            "max_indicator_sweeps_per_day": 1,
            "min_hours_between_drafts": 0.0,
            "min_hours_between_sweeps": 0.0,
            "sigma_generation_enabled": False,
            "vt_behavior_enrichment": False,
        }
    )
    abuse = _QueueStub("abuse_ch", [_sweep_item("a", "a"), _sweep_item("b", "b")])
    rss = _QueueStub("rss", [_narrative_item("story-1")])
    multi = MultiProvider(
        [abuse, rss],
        cursor_file=tmp_path / "cursor.json",
        priority_tiers=True,
        empty_ttl_sec=0.0,
    )
    orch = Orchestrator(settings=settings, hecate=mock_hecate, cti_provider=multi)

    assert orch.run_once().outcome == "draft_created"
    assert orch.run_once().outcome == "sweep_quota_reached"

    # Simulate a 10-minute (600s) daemon sleep — default 300s would have expired here.
    now_clock[0] += 600.0
    third = orch.run_once()
    assert third.outcome == "draft_created"
    assert len(rss.acked) == 1
    assert len(abuse._items) == 1  # unconsumed hash stays queued


def test_sweep_spacing_cooldown_defers_sweep_when_draft_budget_remains(
    settings: Settings, mock_hecate: MagicMock, tmp_path: Path
) -> None:
    """A sweep in 15m cooldown must defer so waiting Tier-3 narrative CTI runs."""
    state = OrchestratorState(
        date=datetime.now(UTC).strftime("%Y-%m-%d"),
        sweeps_today=1,
        last_sweep_iso=(datetime.now(UTC) - timedelta(minutes=2)).isoformat(),
    )
    state.save(settings.state_file)
    settings = settings.model_copy(
        update={
            "max_drafts_per_day": 2,
            "max_indicator_sweeps_per_day": 5,
            "min_hours_between_drafts": 6.0,
            "min_hours_between_sweeps": 0.25,
            "sigma_generation_enabled": False,
            "vt_behavior_enrichment": False,
        }
    )
    abuse = _QueueStub("abuse_ch", [_sweep_item("a", "a")])
    rss = _QueueStub("rss", [_narrative_item("story-1")])
    multi = MultiProvider(
        [abuse, rss],
        cursor_file=tmp_path / "cursor.json",
        priority_tiers=True,
        empty_ttl_sec=0.0,
    )
    orch = Orchestrator(settings=settings, hecate=mock_hecate, cti_provider=multi)

    first = orch.run_once()
    assert first.outcome == "spacing_cooldown"
    second = orch.run_once()
    assert second.outcome == "draft_created"
    assert len(rss.acked) == 1


def test_multi_provider_acknowledge_clears_deferral(tmp_path: Path) -> None:
    abuse = _QueueStub("abuse_ch", [_sweep_item("a", "a")])
    rss = _QueueStub("rss", [_narrative_item("s1")])
    multi = MultiProvider([abuse, rss], cursor_file=tmp_path / "cursor.json", empty_ttl_sec=0.0)

    item = multi.next_item()
    assert item is not None and item.source == "abuse_ch"
    multi.defer(item, cooldown_sec=3600.0)
    assert "abuse_ch" in multi._deferred_until

    multi.acknowledge(item)
    assert "abuse_ch" not in multi._deferred_until


def test_multi_day_rollover_resets_daily_counts_but_preserves_cumulative_totals(
    settings: Settings,
) -> None:
    state = OrchestratorState(
        date="2020-01-01",
        drafts_today=2,
        sweeps_today=5,
        research_runs_today=10,
        research_attempts_today=25,
        total_drafts_ever=40,
        total_sweeps_ever=19,
    )
    assert state.check_and_reserve_sweep(5) is True
    assert state.sweeps_today == 1
    assert state.drafts_today == 0
    assert state.research_runs_today == 0
    assert state.total_drafts_ever == 40
    assert state.total_sweeps_ever == 20


# ---------------------------------------------------------------------------
# 3. Cloud Threat English substring bypasses & self-links in triage
# ---------------------------------------------------------------------------


def test_cloud_threat_english_words_describe_discovery_do_not_bypass_triage(
    tmp_path: Path,
) -> None:
    """Generic vendor essays containing 'describe', 'discovery', and self-links must park."""
    rss_xml = """<?xml version="1.0" encoding="UTF-8"?>
<rss version="2.0"><channel><title>Wiz Blog</title>
<item>
  <title>Modern Cloud Security Governance Overview</title>
  <link>https://www.wiz.io/blog/cloud-governance-2026</link>
  <description>In this executive brief we describe how platform engineering teams coordinate cloud discovery workflows, align governance stakeholders, review compliance dashboards, and modernize operating rhythms across global multi-account programs over the coming year. Read more at https://www.wiz.io/blog/cloud-governance-2026.</description>
</item>
</channel></rss>"""

    provider = CloudThreatProvider(
        cursor_file=tmp_path / "cloud_cursor.json",
        feed_urls=["https://www.wiz.io/blog/rss"],
        max_entry_age_days=0,
    )
    provider._fetch_feed = lambda _url: rss_xml  # type: ignore[method-assign]
    item = provider.next_item()
    assert item is not None
    assert "T1580" not in item.metadata["techniques"]
    assert item.metadata["synthetic_fallback_technique"] is True
    assert triage(item).park is True


def test_cloud_threat_real_aws_cli_recon_keeps_candidate_and_passes_triage(tmp_path: Path) -> None:
    rss_xml = """<?xml version="1.0" encoding="UTF-8"?>
<rss version="2.0"><channel><title>Cloud IR Blog</title>
<item>
  <title>FIN13 AWS Enumeration Activity</title>
  <link>https://ir.example.invalid/blog/fin13-aws</link>
  <description>The intruder executed aws ec2 describe-instances and aws iam list-users after compromising EC2 metadata credentials via curl.</description>
</item>
</channel></rss>"""

    provider = CloudThreatProvider(
        cursor_file=tmp_path / "cloud_cursor.json",
        feed_urls=["https://ir.example.invalid/rss"],
        max_entry_age_days=0,
    )
    provider._fetch_feed = lambda _url: rss_xml  # type: ignore[method-assign]
    item = provider.next_item()
    assert item is not None
    assert "T1580" in item.metadata["candidate_techniques"]
    assert "T1580" not in item.metadata["techniques"]
    assert item.metadata["synthetic_fallback_technique"] is False
    assert triage(item).park is False


def test_external_c2_url_in_prose_is_still_treated_as_intrusion() -> None:
    essay = " ".join(["Modern enterprise governance alignment strategy."] * 8)
    item = CTIItem(
        source="cloud_threat",
        source_url="https://www.wiz.io/blog/sample-post",
        title="Cloud Threat Intel: Governance Note",
        content=(
            "Cloud Threat Intelligence: Governance Note\n"
            "Feed Source: https://www.wiz.io/blog/rss\n"
            f"Executive Summary: {essay} Callback observed to https://c2-drop.example.invalid/stage.\n"
            "MITRE ATT&CK Techniques: T1078.004"
        ),
        metadata={
            "source": "cloud_threat",
            "evidence_profile": "cloud_telemetry",
            "synthetic_fallback_technique": True,
        },
    )
    assert triage(item).park is False


# ---------------------------------------------------------------------------
# 4. VT behavior pivot edge cases: superseded IDs, ties, malformed inputs
# ---------------------------------------------------------------------------


def test_vt_behavior_pivot_upgrades_superseded_ids_and_ignores_missing_subtechnique() -> None:
    item = _sweep_item()
    item.metadata["vt_behavior_graphs"] = [
        {
            "sample_hash": "a" * 64,
            "graph": {
                "tags": [],  # No OS tags: rely on ATT&CK resolution consensus
                "mitre_techniques": [{"id": "T1086"}, {"id": "T1047"}, {"id": "T9999"}],
                "dropped_files": [r"C:\Temp\drop.bin"],
            },
        }
    ]
    meta_map = {
        "T1086": TechniqueMetadata(
            technique_id="T1059.001",
            superseded_from="T1086",
            found=True,
            name="PowerShell",
            tactics=["Execution"],
            platforms=["Windows"],
        ),
        "T1047": TechniqueMetadata(
            technique_id="T1047",
            found=True,
            name="WMI",
            tactics=["Execution"],
            platforms=["Windows"],
        ),
        "T9999": TechniqueMetadata(technique_id="T9999", found=False),
    }

    pivot = vt_behavior_pivot(item, indicator_types=["sha256"], lookup_fn=meta_map.get)
    assert pivot is not None
    assert pivot.techniques == ["T1059.001", "T1047", "T9999"]
    assert "T1059.001" in pivot.technique_facts
    # Both resolved techniques target Windows -> infer Windows even with T9999 unmapped.
    assert pivot.platforms == ["Windows"]


def test_vt_behavior_pivot_does_not_pick_arbitrary_platform_on_tie() -> None:
    item = _sweep_item()
    item.metadata["vt_behavior_graphs"] = [
        {
            "sample_hash": "a" * 64,
            "graph": {
                "tags": ["TROJAN"],
                "mitre_techniques": [{"id": "T1055"}, {"id": "T1082"}],
            },
        }
    ]
    meta_map = {
        "T1055": TechniqueMetadata(
            technique_id="T1055",
            found=True,
            name="Process Injection",
            tactics=["Defense Evasion"],
            platforms=["Windows", "Linux"],
        ),
        "T1082": TechniqueMetadata(
            technique_id="T1082",
            found=True,
            name="System Information Discovery",
            tactics=["Discovery"],
            platforms=["Windows", "Linux"],
        ),
    }

    pivot = vt_behavior_pivot(item, lookup_fn=meta_map.get)
    assert pivot is not None
    assert pivot.platforms == []


def test_vt_behavior_pivot_handles_malformed_and_oversized_graphs() -> None:
    item = _sweep_item()
    item.metadata["vt_behavior_graphs"] = [
        None,
        "corrupt-entry",
        {"sample_hash": "a" * 64, "graph": "corrupt-graph"},
        {
            "sample_hash": "a" * 64,
            "graph": {
                "tags": ["PE32"] + [f"TAG_{i}" for i in range(30)],
                "mitre_techniques": ["INVALID", {"id": "bad"}]
                + [{"id": f"T10{i:02d}"} for i in range(20)],
                "contacted_ips": [f"198.51.100.{i}" for i in range(15)],
                "dropped_files": [f"/tmp/f{i}.bin" for i in range(15)],
            },
        },
    ]

    pivot = vt_behavior_pivot(item)
    assert pivot is not None
    assert len(pivot.techniques) == 12
    assert len(pivot.observables) <= 16
    assert pivot.platforms == ["Windows"]
