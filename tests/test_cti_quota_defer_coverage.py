"""Coverage gaps around dual quota, MultiProvider defer persistence, and VT pivot edges."""

from __future__ import annotations

import json
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from hecate_runner.cti import CTIItem, CTIProvider
from hecate_runner.cti.multi import MultiProvider
from hecate_runner.cti_triage import triage
from hecate_runner.hecate_client import TechniqueMetadata
from hecate_runner.indicator_sweep import vt_behavior_pivot
from hecate_runner.orchestrator_intake import OrchestratorIntakeMixin
from hecate_runner.state import OrchestratorState


class _StubProvider(CTIProvider):
    def __init__(
        self,
        provider_name: str,
        items: list[CTIItem] | None = None,
        *,
        boom: bool = False,
    ) -> None:
        self.name = provider_name
        self._items = list(items or [])
        self.acked: list[CTIItem] = []
        self.closed = False
        self.boom = boom

    def next_item(self) -> CTIItem | None:
        if self.boom:
            raise RuntimeError(f"{self.name} exploded")
        return self._items[0] if self._items else None

    def acknowledge(self, item: CTIItem) -> None:
        self.acked.append(item)
        if self._items and self._items[0] is item:
            self._items.pop(0)

    def close(self) -> None:
        self.closed = True


def _item(source: str, identifier: str = "x") -> CTIItem:
    return CTIItem(
        source=source,
        identifier=identifier,
        title=f"{source} {identifier}",
        content=f"Indicators (1 total): sha256-hash (1)\n- {'a' * 64}",
        metadata={"indicators": {"sha256": ["a" * 64]}},
    )


# ---------------------------------------------------------------------------
# MultiProvider: deferred/cooldown deadline hygiene
# ---------------------------------------------------------------------------


def test_load_deadline_map_skips_expired_and_corrupt(tmp_path: Path) -> None:
    path = tmp_path / "deadlines.json"
    path.write_text(
        json.dumps(
            {
                "live": time.time() + 600,
                "expired": time.time() - 10,
                "bad": "not-a-number",
            }
        ),
        encoding="utf-8",
    )
    loaded = MultiProvider._load_deadline_map(path)
    assert "live" in loaded
    assert "expired" not in loaded
    assert "bad" not in loaded

    bad = tmp_path / "broken.json"
    bad.write_text("{not-json", encoding="utf-8")
    assert MultiProvider._load_deadline_map(bad) == {}
    assert MultiProvider._load_deadline_map(tmp_path / "missing.json") == {}


def test_defer_persists_and_skips_source_until_expiry(tmp_path: Path) -> None:
    abuse = _StubProvider("abuse_ch", [_item("abuse_ch", "hash-1")])
    rss = _StubProvider("rss", [_item("rss", "story-1")])
    multi = MultiProvider(
        [abuse, rss],
        cursor_file=tmp_path / "cursor.json",
        priority_tiers=True,
        empty_ttl_sec=0.0,
    )

    multi.defer(_item("abuse_ch"), cooldown_sec=300.0)
    deferred_path = tmp_path / "cursor.json.deferred.json"
    assert deferred_path.exists()
    on_disk = json.loads(deferred_path.read_text(encoding="utf-8"))
    assert "abuse_ch" in on_disk

    picked = multi.next_item()
    assert picked is not None
    assert picked.source == "rss"

    # Expired deferral is dropped and the source becomes eligible again.
    multi._deferred_until["abuse_ch"] = time.time() - 1
    assert multi._is_deferred("abuse_ch", now=time.time()) is False
    assert "abuse_ch" not in multi._deferred_until


def test_defer_unknown_source_is_noop(tmp_path: Path) -> None:
    multi = MultiProvider(
        [_StubProvider("rss")],
        cursor_file=tmp_path / "cursor.json",
        empty_ttl_sec=0.0,
    )
    multi.defer(_item("missing-provider"), cooldown_sec=60.0)
    assert multi._deferred_until == {}
    assert not (tmp_path / "cursor.json.deferred.json").exists()


def test_defer_with_zero_ttl_advances_without_persisting(tmp_path: Path) -> None:
    abuse = _StubProvider("abuse_ch", [_item("abuse_ch")])
    multi = MultiProvider(
        [abuse],
        cursor_file=tmp_path / "cursor.json",
        empty_ttl_sec=0.0,
    )
    multi.defer(_item("abuse_ch"), cooldown_sec=0.0)
    assert multi._deferred_until == {}
    assert not (tmp_path / "cursor.json.deferred.json").exists()


def test_prune_and_save_drop_expired_deadlines(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    multi = MultiProvider(
        [_StubProvider("rss")],
        cursor_file=tmp_path / "cursor.json",
        empty_ttl_sec=30.0,
    )
    multi._deferred_until = {"old": time.time() - 5, "fresh": time.time() + 500}
    multi._empty_until = {"cold": time.time() - 5, "warm": time.time() + 500}
    multi._save_deferred()
    multi._save_cooldowns()

    deferred = json.loads((tmp_path / "cursor.json.deferred.json").read_text(encoding="utf-8"))
    cooled = json.loads((tmp_path / "cursor.json.cooldowns.json").read_text(encoding="utf-8"))
    assert list(deferred) == ["fresh"]
    assert list(cooled) == ["warm"]

    # Save failures are swallowed (logged) rather than raising.
    monkeypatch.setattr(
        "hecate_runner.cti.multi.atomic_write_text",
        lambda *_a, **_k: (_ for _ in ()).throw(OSError("disk full")),
    )
    multi._save_deferred()
    multi._save_cooldowns()


def test_force_probe_skips_quota_deferred_providers(tmp_path: Path) -> None:
    """Deferred hash feeds must not count as the sole force-probe target."""
    abuse = _StubProvider("abuse_ch", [_item("abuse_ch")], boom=False)
    # OTX empty/cooling; RSS has narrative CTI.
    otx = _StubProvider("otx", [])
    rss = _StubProvider("rss", [_item("rss", "story")])
    multi = MultiProvider(
        [abuse, otx, rss],
        cursor_file=tmp_path / "cursor.json",
        priority_tiers=True,
        empty_ttl_sec=300.0,
    )
    now = time.time()
    multi._deferred_until["abuse_ch"] = now + 600
    multi._empty_until["otx"] = now + 600
    # rss not cooling — should be picked without waiting on deferred abuse_ch
    picked = multi.next_item()
    assert picked is not None
    assert picked.source == "rss"


def test_provider_exception_cools_down_and_continues(tmp_path: Path) -> None:
    bad = _StubProvider("otx", boom=True)
    good = _StubProvider("rss", [_item("rss")])
    multi = MultiProvider(
        [bad, good],
        cursor_file=tmp_path / "cursor.json",
        priority_tiers=False,
        empty_ttl_sec=60.0,
    )
    picked = multi.next_item()
    assert picked is not None
    assert picked.source == "rss"
    assert multi._is_cooling_down("otx", now=time.time())


def test_acknowledge_unknown_source_and_close(tmp_path: Path) -> None:
    a = _StubProvider("rss", [_item("rss")])
    multi = MultiProvider([a], cursor_file=tmp_path / "cursor.json", empty_ttl_sec=0.0)
    multi.acknowledge(_item("nope"))
    assert a.acked == []
    multi.close()
    assert a.closed is True


def test_mark_empty_with_zero_ttl_clears_existing(tmp_path: Path) -> None:
    multi = MultiProvider(
        [_StubProvider("rss")],
        cursor_file=tmp_path / "cursor.json",
        empty_ttl_sec=0.0,
    )
    multi._empty_until["rss"] = time.time() + 999
    multi._mark_empty("rss", now=time.time())
    assert "rss" not in multi._empty_until


# ---------------------------------------------------------------------------
# Sweep state accounting
# ---------------------------------------------------------------------------


def test_sweep_reserve_refund_and_day_roll_isolated_from_drafts() -> None:
    state = OrchestratorState(
        date="1999-01-01", drafts_today=9, sweeps_today=9, total_drafts_ever=3
    )
    assert state.check_and_reserve_sweep(max_per_day=2) is True
    assert state.sweeps_today == 1
    assert state.total_sweeps_ever == 1
    assert state.drafts_today == 0  # day roll cleared drafts
    assert state.total_drafts_ever == 3  # lifetime drafts untouched

    assert state.check_and_reserve_sweep(max_per_day=1) is False
    state.refund_sweep()
    assert state.sweeps_today == 0
    assert state.total_sweeps_ever == 0

    # refund is floor-clamped
    state.refund_sweep()
    assert state.sweeps_today == 0
    assert state.total_sweeps_ever == 0


def test_sweep_spacing_tracks_last_sweep_iso() -> None:
    state = OrchestratorState()
    assert state.check_sweep_spacing(1.0) == (True, 0.0)
    state.last_sweep_iso = datetime.now(UTC).isoformat()
    spaced, elapsed = state.check_sweep_spacing(2.0)
    assert spaced is False
    assert elapsed < 0.1
    state.last_sweep_iso = (datetime.now(UTC) - timedelta(hours=3)).isoformat()
    assert state.check_sweep_spacing(2.0) == (True, 0.0)


def test_intake_mixin_default_refund_uses_draft_slot() -> None:
    mixin = OrchestratorIntakeMixin()
    state = OrchestratorState()
    assert state.check_and_reserve_draft(5) is True
    mixin._refund_reserved_slot(state)
    assert state.drafts_today == 0
    assert state.total_drafts_ever == 0


# ---------------------------------------------------------------------------
# VT pivot edge cases
# ---------------------------------------------------------------------------


def test_vt_behavior_pivot_returns_none_for_empty_or_junk_graphs() -> None:
    item = _item("malwarebazaar")
    assert vt_behavior_pivot(item) is None

    item.metadata["vt_behavior_graphs"] = "not-a-list"
    assert vt_behavior_pivot(item) is None

    item.metadata["vt_behavior_graphs"] = ["skip-me", {"graph": []}, {"graph": {}}]
    assert vt_behavior_pivot(item) is None


def test_vt_behavior_pivot_lookup_errors_and_platform_inference() -> None:
    item = _item("malwarebazaar")
    item.metadata["vt_behavior_graphs"] = [
        {
            "mitre_techniques": ["T1059.001", "not-a-tech", {"id": "T1027"}],
            "tags": ["elf", "linux"],
            "contacted_ips": ["203.0.113.9"],
            "dropped_files": ["/tmp/evil.so"],
        }
    ]

    def boom(tid: str) -> TechniqueMetadata:
        if tid == "T1059.001":
            raise RuntimeError("lookup down")
        return TechniqueMetadata(
            technique_id=tid,
            found=True,
            name="Obfuscated Files",
            tactics=["Defense Evasion"],
            platforms=["Linux"],
        )

    pivot = vt_behavior_pivot(item, indicator_types=["sha256"], lookup_fn=boom)
    assert pivot is not None
    assert pivot.techniques == ["T1059.001", "T1027"]
    assert pivot.platforms == ["Linux"]
    assert "evil.so" in pivot.observables
    assert "203.0.113.9" in pivot.observables


# ---------------------------------------------------------------------------
# Classifier: synthetic fallback without explicit metadata flag
# ---------------------------------------------------------------------------


def test_cloud_threat_synthetic_fallback_parked_without_explicit_flag() -> None:
    item = CTIItem(
        source="cloud_threat",
        title="Cloud Threat Intel: Strengthening Enterprise Resilience",
        content=(
            "Cloud Threat Intelligence: Strengthening Enterprise Resilience\n"
            "Feed Source: https://www.wiz.io/blog/rss\n"
            "Executive Summary: Modern security teams face growing complexity across "
            "multi-cloud environments when coordinating governance workflows, executive "
            "stakeholders, compliance reporting frameworks, and developer productivity "
            "initiatives across large distributed organizations over extended planning "
            "horizons and budget cycles while aligning board risk appetite with platform "
            "roadmap commitments and shared services operating models.\n"
            "MITRE ATT&CK Techniques: T1078.004"
        ),
        metadata={
            "evidence_profile": "cloud_telemetry",
            "cves": [],
            "iam_actions": [],
            "k8s_terms": [],
            "techniques": ["T1078.004"],
        },
    )
    verdict = triage(item)
    assert verdict.park is True
