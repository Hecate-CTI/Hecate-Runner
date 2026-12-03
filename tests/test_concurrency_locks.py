"""Concurrency and locking tests for shared orchestrator state, SIEM writes, CTI cursors, and Slack caches."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import nullcontext
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock

import pytest

from hecate_runner.config import Settings
from hecate_runner.cti import CTIItem, CTIProvider
from hecate_runner.cti.malwarebazaar import MalwareBazaarCursorState
from hecate_runner.cti.multi import MultiProvider
from hecate_runner.cti.rss import RssCursorState, RssProvider
from hecate_runner.hunt_writer import DraftHuntRequest
from hecate_runner.notifications import SlackNotificationRouter
from hecate_runner.orchestrator import Orchestrator
from hecate_runner.siem_drift import (
    decommission_hunt_queries,
    init_drift_db,
    reconcile_hunt_queries,
)
from hecate_runner.slack_bot import (
    SlackBotService,
    deploy_queries_for_hunt,
    undeploy_queries_for_hunt,
)
from hecate_runner.state import OrchestratorState
from hecate_runner.work_locks import siem_mutate_lock


class _BarrierProvider(CTIProvider):
    """Forces concurrent orchestrator workers to race at intake before quota reservation."""

    def __init__(self, items: list[CTIItem], barrier: threading.Barrier | None = None) -> None:
        self.name = "rss"
        self._lock = threading.Lock()
        self._items = list(items)
        self._barrier = barrier

    def next_item(self) -> CTIItem | None:
        if self._barrier is not None:
            self._barrier.wait(timeout=5.0)
        with self._lock:
            return self._items[0] if self._items else None

    def acknowledge(self, item: CTIItem) -> None:
        with self._lock, self._items_lock() if False else self._lock:
            if item in self._items:
                self._items.remove(item)


# ---------------------------------------------------------------------------
# 1. OrchestratorState locked RMW prevents double reservations & lost updates
# ---------------------------------------------------------------------------


def test_orchestrator_state_mutate_serializes_concurrent_workers(tmp_path: Path) -> None:
    state_file = tmp_path / "orchestrator_state.json"
    OrchestratorState(date=datetime.now(UTC).strftime("%Y-%m-%d")).save(state_file)

    draft_wins = 0
    sweep_wins = 0
    count_lock = threading.Lock()
    barrier = threading.Barrier(12)

    def _worker(idx: int) -> None:
        nonlocal draft_wins, sweep_wins
        barrier.wait(timeout=5.0)
        with OrchestratorState.mutate(state_file) as st:
            if idx % 2 == 0:
                ok = st.check_and_reserve_draft(3)
                if ok:
                    with count_lock:
                        draft_wins += 1
            else:
                ok = st.check_and_reserve_sweep(4)
                if ok:
                    with count_lock:
                        sweep_wins += 1

    with ThreadPoolExecutor(max_workers=12) as pool:
        futures = [pool.submit(_worker, i) for i in range(12)]
        for fut in futures:
            fut.result()

    final = OrchestratorState.load(state_file)
    assert draft_wins == 3
    assert sweep_wins == 4
    assert final.drafts_today == 3
    assert final.sweeps_today == 4
    assert final.total_drafts_ever == 3
    assert final.total_sweeps_ever == 4


def test_orchestrator_state_mutate_serializes_across_os_processes(tmp_path: Path) -> None:
    """Real multi-process flock test verifying zero lost quota increments across PIDs."""
    state_file = tmp_path / "orchestrator_state.json"
    OrchestratorState(date=datetime.now(UTC).strftime("%Y-%m-%d")).save(state_file)
    script = (
        "from pathlib import Path; import sys; "
        "from hecate_runner.state import OrchestratorState; "
        "p = Path(sys.argv[1]); "
        "[OrchestratorState.mutate(p).__enter__() for _ in range(0)];\n"
        "for i in range(10):\n"
        "    with OrchestratorState.mutate(p) as st:\n"
        "        st.check_and_reserve_draft(100)\n"
        "        st.check_and_reserve_sweep(100)\n"
    )
    env = dict(os.environ)
    env["PYTHONPATH"] = str(Path(__file__).resolve().parents[1] / "src")
    procs = [
        subprocess.Popen([sys.executable, "-c", script, str(state_file)], env=env) for _ in range(4)
    ]
    for proc in procs:
        assert proc.wait(timeout=15) == 0

    final = OrchestratorState.load(state_file)
    assert final.drafts_today == 40
    assert final.sweeps_today == 40
    assert final.total_drafts_ever == 40
    assert final.total_sweeps_ever == 40


def test_concurrent_run_once_calls_cannot_exceed_daily_draft_quota(
    settings: Settings, mock_hecate: MagicMock
) -> None:
    settings = settings.model_copy(
        update={
            "max_drafts_per_day": 1,
            "min_hours_between_drafts": 0.0,
            "sigma_generation_enabled": False,
            "vt_behavior_enrichment": False,
            "campaign_clustering_enabled": False,
        }
    )
    items = [
        CTIItem(
            source="rss",
            identifier=f"story-{i}",
            content="APT29 executed powershell.exe -enc AAAA via schtasks.exe on Windows Server 2022.",
            metadata={"techniques": ["T1059.001"]},
            title=f"APT29 Scheduled Stager {i}",
        )
        for i in range(2)
    ]
    barrier = threading.Barrier(2)

    class _SyncFeed(CTIProvider):
        name = "rss"

        def __init__(self) -> None:
            self._lock = threading.Lock()
            self._idx = 0

        def next_item(self) -> CTIItem | None:
            with self._lock:
                my_item = items[min(self._idx, len(items) - 1)]
                self._idx += 1
            barrier.wait(timeout=5.0)
            return my_item

        def acknowledge(self, item: CTIItem) -> None:
            return None

    feed = _SyncFeed()
    orch1 = Orchestrator(settings=settings, hecate=mock_hecate, cti_provider=feed)
    orch2 = Orchestrator(settings=settings, hecate=mock_hecate, cti_provider=feed)

    with ThreadPoolExecutor(max_workers=2) as pool:
        r1_fut = pool.submit(orch1.run_once)
        r2_fut = pool.submit(orch2.run_once)
        outcomes = sorted([r1_fut.result().outcome, r2_fut.result().outcome])

    assert outcomes == ["draft_created", "quota_reached"]
    final = OrchestratorState.load(settings.state_file)
    assert final.drafts_today == 1
    assert final.total_drafts_ever == 1


# ---------------------------------------------------------------------------
# 2. Shared SIEM write lock serializes deploy / reconcile / undeploy / decommission
# ---------------------------------------------------------------------------


def _make_live_hunt_fixture(workspace: Path, hunt_id: str = "H-0100") -> DraftHuntRequest:
    hunt_dir = workspace / "hunts" / "2026" / "Q4"
    hunt_dir.mkdir(parents=True, exist_ok=True)
    hunt_file = hunt_dir / f"{hunt_id}.md"
    hunt_file.write_text(
        f"""---
id: {hunt_id}
title: Test Live Lock Hunt
status: active
lifecycle_status: active
platforms:
  - Windows
techniques:
  - T1059.001
bas_validation:
  validated: true
  status: detection_confirmed
---
# {hunt_id}
""",
        encoding="utf-8",
    )
    qdir = workspace / "queries" / hunt_id
    qdir.mkdir(parents=True, exist_ok=True)
    (qdir / "rule.spl").write_text('index=main Image="*\\\\powershell.exe"', encoding="utf-8")
    init_drift_db(workspace).close()
    return MagicMock()


def test_siem_mutate_lock_serializes_live_operations_and_allows_reentrant_decommission(
    settings: Settings, monkeypatch: pytest.MonkeyPatch
) -> None:
    workspace = settings.hecate_workspace
    _make_live_hunt_fixture(workspace, "H-0100")

    monkeypatch.setattr(
        "hecate_runner.deploy_safety.assert_live_deploy_allowed", lambda *_a, **_kw: None
    )
    monkeypatch.setattr(
        "hecate_runner.siem_targets.target_has_credentials", lambda *_a, **_kw: True
    )
    monkeypatch.setattr("hecate_runner.slack_bot.target_has_credentials", lambda *_a, **_kw: True)
    monkeypatch.setattr("hecate_runner.siem_drift.target_has_credentials", lambda *_a, **_kw: True)
    monkeypatch.setattr(
        "hecate_runner.slack_bot.should_filter_wildcard_targets", lambda **_kw: False
    )
    monkeypatch.setattr(
        "hecate_runner.siem_drift.should_filter_wildcard_targets", lambda **_kw: False
    )

    state_guard = threading.Lock()
    active_ops = 0
    max_concurrent_ops = 0
    calls: list[str] = []

    def _enter_remote(label: str) -> None:
        nonlocal active_ops, max_concurrent_ops
        with state_guard:
            active_ops += 1
            max_concurrent_ops = max(max_concurrent_ops, active_ops)
            calls.append(label)
        time.sleep(0.05)

    def _exit_remote() -> None:
        nonlocal active_ops
        with state_guard:
            active_ops -= 1

    def _fake_deploy(**kwargs: Any) -> dict[str, Any]:
        _enter_remote("deploy")
        try:
            return {"ok": True, "status": "deployed", "remote_id": "saved-1"}
        finally:
            _exit_remote()

    def _fake_undeploy(**kwargs: Any) -> dict[str, Any]:
        _enter_remote("undeploy")
        try:
            return {"ok": True, "status": "undeployed", "remote_id": "saved-1"}
        finally:
            _exit_remote()

    def _fake_sync(**kwargs: Any) -> dict[str, Any]:
        return {"ok": True, "status": "drifted", "remote_id": "saved-1"}

    monkeypatch.setattr("hecate_agent.api.get_query_deployer", lambda: nullcontext(object()))
    monkeypatch.setattr("hecate_agent.api.deploy_transpiled_query", _fake_deploy)
    monkeypatch.setattr("hecate_agent.api.undeploy_transpiled_query", _fake_undeploy)
    monkeypatch.setattr("hecate_agent.api.sync_transpiled_query", _fake_sync)

    # First verify reentrant decommission_hunt_queries (calls undeploy_queries_for_hunt internally) does NOT deadlock.
    res = decommission_hunt_queries(workspace, "H-0100", dry_run=False, retire_hunt=False)
    assert res["total_decommissioned"] == 1

    # Now launch concurrent deploy, reconcile, and undeploy against the same workspace.
    with ThreadPoolExecutor(max_workers=3) as pool:
        f1 = pool.submit(deploy_queries_for_hunt, workspace, "H-0100", False, "splunk_spl")
        f2 = pool.submit(
            reconcile_hunt_queries,
            workspace,
            "H-0100",
            target="splunk_spl",
            dry_run=False,
            force=True,
        )
        f3 = pool.submit(undeploy_queries_for_hunt, workspace, "H-0100", False, "splunk_spl")
        f1.result()
        f2.result()
        f3.result()

    assert max_concurrent_ops == 1, f"Concurrent SIEM pushes overlapped: {calls}"
    assert len(calls) >= 4


def test_orchestrator_inline_live_deploy_respects_siem_mutate_lock(
    settings: Settings, mock_hecate: MagicMock, monkeypatch: pytest.MonkeyPatch
) -> None:
    workspace = settings.hecate_workspace
    _make_live_hunt_fixture(workspace, "H-0101")
    settings = settings.model_copy(update={"siem_deploy_dry_run": False, "auto_deploy_sigma": True})
    orch = Orchestrator(settings=settings, hecate=mock_hecate, cti_provider=MagicMock())

    monkeypatch.setattr(
        "hecate_runner.deploy_safety.assert_live_deploy_allowed", lambda *_a, **_kw: None
    )
    monkeypatch.setattr("hecate_runner.siem_targets.is_isolated_read_only_worker", lambda: False)
    monkeypatch.setattr(
        "hecate_runner.siem_targets.target_has_credentials", lambda *_a, **_kw: True
    )
    monkeypatch.setattr("hecate_agent.api.get_query_deployer", lambda: nullcontext(object()))

    deploy_time: list[float] = []
    release_time: list[float] = []

    def _fake_deploy(**kwargs: Any) -> dict[str, Any]:
        deploy_time.append(time.monotonic())
        return {"ok": True, "status": "deployed", "target": "splunk_spl"}

    monkeypatch.setattr("hecate_agent.api.deploy_transpiled_query", _fake_deploy)

    class _TranspileRes:
        success = True
        query = 'index=main Image="cmd.exe"'

    rule = {
        "title": "Test",
        "rule_yaml": "title: Test\n",
        "techniques": ["T1059.001"],
        "_transpile": {"splunk_spl": _TranspileRes()},
    }
    req = MagicMock()
    req.hunt_id = "H-0101"

    def _holder() -> None:
        with siem_mutate_lock(workspace, dry_run=False):
            time.sleep(0.15)
            release_time.append(time.monotonic())

    with ThreadPoolExecutor(max_workers=2) as pool:
        h_fut = pool.submit(_holder)
        time.sleep(0.03)
        d_fut = pool.submit(
            orch._deploy_native_queries, req, [rule], workspace / "queries" / "H-0101"
        )
        h_fut.result()
        out = d_fut.result()

    assert len(out) == 1
    assert deploy_time[0] >= release_time[0]


# ---------------------------------------------------------------------------
# 3. CTI cursor / cooldown / deferred JSON locks
# ---------------------------------------------------------------------------


def test_concurrent_rss_acknowledgements_preserve_all_feed_entries(tmp_path: Path) -> None:
    cursor_file = tmp_path / "rss_cursor.json"

    def _ack(idx: int) -> None:
        provider = RssProvider(
            cursor_file=cursor_file, feed_urls=[f"https://feed-{idx}.invalid/rss"]
        )
        provider.acknowledge(
            CTIItem(
                content="x",
                source="rss",
                metadata={
                    "feed_url": f"https://feed-{idx % 4}.invalid/rss",
                    "entry_id": f"e-{idx}",
                },
            )
        )

    with ThreadPoolExecutor(max_workers=8) as pool:
        for fut in [pool.submit(_ack, i) for i in range(24)]:
            fut.result()

    cursor = RssCursorState.load(cursor_file)
    total_saved = sum(len(v) for v in cursor.seen_ids.values())
    assert total_saved == 24


def test_concurrent_malwarebazaar_record_hash_preserves_all_hashes(tmp_path: Path) -> None:
    cursor_file = tmp_path / "mb_cursor.json"

    def _record(idx: int) -> None:
        state = MalwareBazaarCursorState.from_file(cursor_file)
        state.record_hash(f"{idx:064x}", cursor_file)

    with ThreadPoolExecutor(max_workers=8) as pool:
        for fut in [pool.submit(_record, i) for i in range(30)]:
            fut.result()

    reloaded = MalwareBazaarCursorState.from_file(cursor_file)
    assert len(reloaded.seen_hashes) == 30


def test_concurrent_multi_provider_defer_and_cooldown_preserve_entries(tmp_path: Path) -> None:
    cursor_file = tmp_path / "multi.json"

    class _Noop(CTIProvider):
        def __init__(self, name: str) -> None:
            self.name = name

        def next_item(self) -> CTIItem | None:
            return None

        def acknowledge(self, item: CTIItem) -> None:
            return None

    providers = [_Noop(f"src-{i}") for i in range(6)]
    m1 = MultiProvider(providers, cursor_file=cursor_file, empty_ttl_sec=60.0)
    m2 = MultiProvider(providers, cursor_file=cursor_file, empty_ttl_sec=60.0)

    def _op(i: int) -> None:
        target = m1 if i % 2 == 0 else m2
        item = CTIItem(content="x", source=f"src-{i}")
        target.defer(item, cooldown_sec=600.0)
        target._mark_empty(f"src-{i}", now=time.time())

    with ThreadPoolExecutor(max_workers=6) as pool:
        for fut in [pool.submit(_op, i) for i in range(6)]:
            fut.result()

    deferred_data = json.loads((tmp_path / "multi.json.deferred.json").read_text(encoding="utf-8"))
    cooldown_data = json.loads((tmp_path / "multi.json.cooldowns.json").read_text(encoding="utf-8"))
    assert len(deferred_data) == 6
    assert len(cooldown_data) == 6


# ---------------------------------------------------------------------------
# 4. SlackNotificationRouter.record_notified locked RMW
# ---------------------------------------------------------------------------


def test_slack_record_notified_concurrent_writers_drop_zero_keys(settings: Settings) -> None:
    router = SlackNotificationRouter(settings)
    barrier = threading.Barrier(10)

    def _writer(worker_id: int) -> None:
        barrier.wait(timeout=5.0)
        for j in range(6):
            router.record_notified(f"item-{worker_id}-{j}")

    with ThreadPoolExecutor(max_workers=10) as pool:
        for fut in [pool.submit(_writer, i) for i in range(10)]:
            fut.result()

    data = json.loads(router._notified_cache_path.read_text(encoding="utf-8"))
    assert len(data["notified_keys"]) == 60
    assert router.is_already_notified("item-9-5") is True


# ---------------------------------------------------------------------------
# 5. SlackBotService._thread_hunt_map synchronization, bound, and TTL eviction
# ---------------------------------------------------------------------------


def test_slack_bot_thread_hunt_map_thread_safe_and_bounded(settings: Settings) -> None:
    bot = SlackBotService(settings=settings, app=MagicMock())

    def _writer(tid: int) -> None:
        for j in range(100):
            ts = f"1700.{tid:02d}{j:03d}"
            bot.register_thread_hunt(ts, f"H-{tid:02d}{j:02d}")
            _ = bot._lookup_thread_hunt(ts)

    with ThreadPoolExecutor(max_workers=8) as pool:
        for fut in [pool.submit(_writer, i) for i in range(8)]:
            fut.result()

    # 800 total writes -> capped cleanly at 500 entries without RuntimeError.
    assert len(bot._thread_hunt_map) == bot._THREAD_HUNT_MAX_ENTRIES


def test_slack_bot_thread_hunt_map_evicts_expired_entries(
    settings: Settings, monkeypatch: pytest.MonkeyPatch
) -> None:
    clock = [1000.0]
    monkeypatch.setattr("hecate_runner.slack_bot.time.monotonic", lambda: clock[0])

    bot = SlackBotService(settings=settings, app=MagicMock())
    bot.register_thread_hunt("1700.001", "H-0001")
    assert bot._lookup_thread_hunt("1700.001") == "H-0001"

    clock[0] += bot._THREAD_HUNT_TTL_SEC + 10.0
    assert bot._lookup_thread_hunt("1700.001") is None
    assert len(bot._thread_hunt_map) == 0
