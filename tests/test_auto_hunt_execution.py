"""Tests for Phase 1 Auto Hunt Execution Engine.

Verifies:
- COUNT-FIRST Safe Execution Gate (SPL, KQL, EQL, CQL, Mock)
- WatermarkStore SQLite persistence & staging
- HuntExecutionScheduler discovery, eligibility, staging, execution, and frontmatter sync
- CLI sweep commands (list, stage, pending, approve, reject, run)
- Slack action simulation (hecate_approve_sweep, hecate_reject_sweep)
"""

from __future__ import annotations

from pathlib import Path

import pytest
from typer.testing import CliRunner

from hecate_runner.cli import app
from hecate_runner.config import Settings
from hecate_runner.execution.safe_gate import (
    SafeExecutionGate,
    build_count_query,
    extract_count_from_result,
)
from hecate_runner.execution.scheduler import HuntExecutionScheduler
from hecate_runner.execution.watermark_store import WatermarkStore
from hecate_runner.lifecycle import get_hunt_lifecycle
from hecate_runner.query_execution import MockQueryProvider, ProposedQuery, QueryResult
from hecate_runner.slack_sim import SlackBotSimulator

runner = CliRunner()


@pytest.fixture
def mock_workspace(tmp_path: Path) -> Path:
    """Create a temporary workspace populated with active hunts and queries."""
    workspace = tmp_path / "workspace"
    workspace.mkdir()

    # Create active hunt H-0021
    hunts_dir = workspace / "hunts" / "2026" / "Q4"
    hunts_dir.mkdir(parents=True)
    hunt_file = hunts_dir / "H-0021.md"
    hunt_file.write_text(
        """---
hunt_id: H-0021
title: "Adversaries deploy malicious Node-RED flows"
status: active
findings_count: 0
execution_run_count: 0
tags: ["production"]
---

# H-0021: Node-RED Malicious Execution Hunt

### Hypothesis
Adversaries use unauthenticated HTTP POST requests to deploy flows.
""",
        encoding="utf-8",
    )

    # Create transpiled queries for H-0021
    queries_dir = workspace / "queries" / "H-0021"
    queries_dir.mkdir(parents=True)
    (queries_dir / "rule_process.spl").write_text(
        'ParentImage="*/node" Image="*/sh" CommandLine="* -c *"',
        encoding="utf-8",
    )
    (queries_dir / "rule_process.kql").write_text(
        'DeviceProcessEvents | where ProcessCommandLine contains "node-red"',
        encoding="utf-8",
    )

    # State dir
    (workspace / "state").mkdir(parents=True)
    return workspace


# --- SafeExecutionGate & COUNT-FIRST tests -----------------------------------


def test_build_count_query_dialects() -> None:
    spl = 'Image="*/sh" CommandLine="* -c *"'
    assert build_count_query(spl, "splunk") == f"{spl} | stats count"
    assert build_count_query(f"{spl} | stats count", "splunk") == f"{spl} | stats count"
    assert (
        build_count_query(f"{spl} | stats count by user", "splunk")
        == f"{spl} | stats count by user | stats sum(count) as count"
    )

    kql = "DeviceProcessEvents | where ProcessCommandLine contains 'test'"
    kql_count = build_count_query(kql, "sentinel")
    assert "| summarize count()" in kql_count
    assert "__hecate_bounded_query" in kql_count

    kql_let = "let timeframe = 1d;\nDeviceProcessEvents | where TimeGenerated > ago(timeframe)"
    kql_let_count = build_count_query(kql_let, "sentinel")
    assert "__hecate_bounded_query" not in kql_let_count
    assert kql_let_count.endswith("| summarize count()")

    cql = "CommandLine = /.*test.*/"
    assert build_count_query(cql, "crowdstrike") == f"{cql} | count()"


def test_extract_count_from_result() -> None:
    # From direct row count
    res1 = QueryResult(outcome="executed", provider="mock", row_count=42)
    assert extract_count_from_result(res1) == 42

    # From events dict with count_
    res2 = QueryResult(
        outcome="executed",
        provider="sentinel",
        row_count=1,
        events=[{"count_": 17}],
    )
    assert extract_count_from_result(res2) == 17

    # From multiple grouped events dict with count
    res_multi = QueryResult(
        outcome="executed",
        provider="splunk",
        row_count=2,
        events=[{"user": "alice", "count": 10}, {"user": "bob", "count": 25}],
    )
    assert extract_count_from_result(res_multi) == 35

    # From detail JSON
    res3 = QueryResult(
        outcome="executed",
        provider="sentinel",
        row_count=1,
        detail='{"rows": [[55]]}',
    )
    assert extract_count_from_result(res3) == 55

    # From error
    res_err = QueryResult(outcome="error", provider="mock", row_count=0)
    assert extract_count_from_result(res_err) == 0


def test_safe_execution_gate_clean_run() -> None:
    """When COUNT query returns 0, no raw telemetry is fetched."""
    mock_provider = MockQueryProvider(responses=[0])
    gate = SafeExecutionGate(mock_provider, max_auto_fetch=200)

    proposed = ProposedQuery(
        hunt_id="H-0021",
        data_source="splunk",
        query_text='Image="*/sh"',
        time_range_days=1,
        limit=100,
    )
    result = gate.execute_safely(proposed)

    assert result.ok
    assert result.outcome == "clean"
    assert result.matched_count == 0
    assert len(mock_provider.executed_queries) == 1  # Only COUNT query was executed!
    assert "count" in mock_provider.executed_queries[0].query_text.lower()


def test_safe_execution_gate_hits_detected() -> None:
    """When COUNT returns 5, raw query is fetched bounded to 5."""
    mock_provider = MockQueryProvider(responses=[5, 5])
    gate = SafeExecutionGate(mock_provider, max_auto_fetch=200)

    proposed = ProposedQuery(
        hunt_id="H-0021",
        data_source="splunk",
        query_text='Image="*/sh"',
        time_range_days=1,
        limit=100,
    )
    result = gate.execute_safely(proposed)

    assert result.ok
    assert result.outcome == "hits_detected"
    assert result.matched_count == 5
    assert len(mock_provider.executed_queries) == 2  # 1 COUNT + 1 raw fetch
    assert mock_provider.executed_queries[1].limit == 5
    assert len(result.events) == 5


def test_safe_execution_gate_overmatch() -> None:
    """When COUNT exceeds max_auto_fetch, raw query retrieval is halted."""
    mock_provider = MockQueryProvider(responses=[450])
    gate = SafeExecutionGate(mock_provider, max_auto_fetch=200)

    proposed = ProposedQuery(
        hunt_id="H-0021",
        data_source="splunk",
        query_text='Image="*/sh"',
        time_range_days=1,
        limit=100,
    )
    result = gate.execute_safely(proposed)

    assert not result.ok
    assert result.outcome == "overmatch"
    assert result.matched_count == 450
    assert len(mock_provider.executed_queries) == 1  # Raw fetch was prevented!
    assert "exceeding auto-fetch limit" in result.detail


# --- WatermarkStore SQLite tests ---------------------------------------------


def test_watermark_store_persistence(tmp_path: Path) -> None:
    db_path = tmp_path / "watermarks.db"
    store = WatermarkStore(db_path)

    # Initial watermark check
    assert store.get_watermark("H-0021") is None

    # Update watermark
    wm = store.update_watermark(
        hunt_id="H-0021",
        target_siem="splunk",
        query_file="rule.spl",
        last_window_start="2026-11-08T00:00:00Z",
        last_window_end="2026-11-09T00:00:00Z",
        outcome="clean",
        matched_count=0,
    )
    assert wm.hunt_id == "H-0021"
    assert wm.run_count == 1

    # Stage sweep
    sweep = store.stage_sweep(
        hunt_id="H-0021",
        target_siem="splunk",
        query_file="rule.spl",
        query_text='Image="*/sh"',
        time_range_days=1,
    )
    assert sweep.status == "pending_approval"
    assert sweep.sweep_id.startswith("SWEEP-H-0021-")

    # Retrieve staged sweep
    loaded = store.get_staged_sweep(sweep.sweep_id)
    assert loaded is not None
    assert loaded.hunt_id == "H-0021"

    # Mark executed
    store.mark_sweep_status(
        sweep.sweep_id,
        status="executed",
        actor="analyst",
        outcome="clean",
        matched_count=0,
    )
    assert store.get_staged_sweep(sweep.sweep_id).status == "executed"


# --- HuntExecutionScheduler tests --------------------------------------------


def test_repeated_clean_sweeps_keep_history_without_rewriting_hunt(mock_workspace: Path) -> None:
    settings = Settings(hecate_workspace=mock_workspace, query_provider="mock")
    scheduler = HuntExecutionScheduler(
        settings=settings, provider=MockQueryProvider(responses=[0, 0])
    )
    hunt = mock_workspace / "hunts" / "2026" / "Q4" / "H-0021.md"

    first = scheduler.stage_sweeps(hunt_id="H-0021", force=True)[0]
    assert scheduler.execute_sweep(first.sweep_id, approver="test").outcome == "clean"
    first_content = hunt.read_text()
    second = scheduler.stage_sweeps(hunt_id="H-0021", force=True)[0]
    assert scheduler.execute_sweep(second.sweep_id, approver="test").outcome == "clean"

    assert hunt.read_text() == first_content
    watermark = scheduler.store.get_watermark("H-0021")
    assert watermark is not None and watermark.run_count == 2
    assert scheduler.store.get_staged_sweep(second.sweep_id).status == "executed"


def test_scheduler_stage_and_execute(mock_workspace: Path, monkeypatch) -> None:
    def no_model(*args, **kwargs):
        raise RuntimeError("No model configured for this offline scheduler test")

    monkeypatch.setattr("hecate_agent.core.llm_router.create_router", no_model)
    settings = Settings(
        hecate_workspace=mock_workspace,
        query_provider="mock",
        auto_hunt_max_fetch=200,
    )
    mock_provider = MockQueryProvider(responses=[3, 3])
    scheduler = HuntExecutionScheduler(settings=settings, provider=mock_provider)

    # Discover active hunts
    HuntExecutionScheduler.clear_frontmatter_cache()
    active = scheduler.discover_active_hunts()
    assert len(active) == 1
    assert active[0]["hunt_id"] == "H-0021"
    # Second discovery reuses mtime-cached frontmatter.
    active2 = scheduler.discover_active_hunts()
    assert active2[0]["hunt_id"] == "H-0021"
    assert active2[0]["frontmatter"] is active[0]["frontmatter"]

    # Stage sweep
    staged_list = scheduler.stage_sweeps(hunt_id="H-0021", force=True)
    assert len(staged_list) == 1
    sweep = staged_list[0]
    assert sweep.status == "pending_approval"

    # Execute staged sweep
    result = scheduler.execute_sweep(sweep.sweep_id, approver="test_analyst")
    assert result.ok
    assert result.outcome == "hits_detected"
    assert result.matched_count == 3

    # Check watermark updated
    wm = scheduler.store.get_watermark("H-0021")
    assert wm is not None
    assert wm.last_outcome == "hits_detected"
    assert wm.last_matched_count == 3
    assert wm.run_count == 1

    # Check frontmatter and markdown body updated
    lifecycle = get_hunt_lifecycle(mock_workspace, "H-0021")
    assert lifecycle["is_active"]
    hunt_file = mock_workspace / "hunts" / "2026" / "Q4" / "H-0021.md"
    body = hunt_file.read_text(encoding="utf-8")
    assert "findings_count: 3" in body
    assert "execution_run_count: 1" in body
    assert "Automated Hunt Execution" in body


# --- CLI command tests -------------------------------------------------------


def test_cli_sweep_flow(mock_workspace: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("HECATE_WORKSPACE", str(mock_workspace))
    monkeypatch.setenv("HECATE_RUNNER_QUERY_PROVIDER", "mock")
    monkeypatch.setenv("HECATE_MOCK_QUERY_ROWS", "0")

    # 1. Sweep list
    res_list = runner.invoke(app, ["sweep", "list", "--force"])
    assert res_list.exit_code == 0
    assert "H-0021" in res_list.stdout

    # 2. Stage sweep
    res_stage = runner.invoke(app, ["sweep", "stage", "--force"])
    assert res_stage.exit_code == 0
    assert "Staged 1 hunt sweep(s)" in res_stage.stdout

    # 3. Sweep pending
    res_pending = runner.invoke(app, ["sweep", "pending"])
    assert res_pending.exit_code == 0
    assert "SWEEP-H-0021" in res_pending.stdout

    # 4. Sweep approve
    res_appr = runner.invoke(app, ["sweep", "approve", "H-0021", "--yes"])
    assert res_appr.exit_code == 0
    assert "Not observed:" in res_appr.stdout or "clean" in res_appr.stdout


def test_cli_sweep_reject(mock_workspace: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("HECATE_WORKSPACE", str(mock_workspace))
    monkeypatch.setenv("HECATE_RUNNER_QUERY_PROVIDER", "mock")

    # Stage
    runner.invoke(app, ["sweep", "stage", "--force"])

    # Reject
    res_rej = runner.invoke(app, ["sweep", "reject", "H-0021", "--reason", "Not relevant"])
    assert res_rej.exit_code == 0
    assert "rejected" in res_rej.stdout


# --- Slack simulation tests --------------------------------------------------


def test_slack_simulation_sweep_actions(
    mock_workspace: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("HECATE_WORKSPACE", str(mock_workspace))
    monkeypatch.setenv("HECATE_RUNNER_QUERY_PROVIDER", "mock")
    monkeypatch.setenv("HECATE_MOCK_QUERY_ROWS", "0")

    settings = Settings(hecate_workspace=mock_workspace, query_provider="mock")
    sim = SlackBotSimulator(settings)

    # Stage a sweep first
    scheduler = HuntExecutionScheduler(settings=settings)
    staged = scheduler.stage_sweeps(hunt_id="H-0021", force=True)[0]

    # Simulate Slack button click "hecate_approve_sweep"
    res = sim.simulate_action("hecate_approve_sweep", staged.sweep_id, user="secops_lead")
    assert res["ok"]
    assert "Clean Sweep" in res["message"] or "Hunt Sweep Executed" in res["message"]


def test_scheduler_slack_notification_filtering(
    mock_workspace: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def no_model(*args, **kwargs):
        raise RuntimeError("No model")

    monkeypatch.setattr("hecate_agent.core.llm_router.create_router", no_model)

    notifications_executed: list[object] = []

    # 1. Clean run with default slack_notify_clean_sweeps=False and auto_hunt_approval_required=False
    settings_clean = Settings(
        hecate_workspace=mock_workspace,
        query_provider="mock",
        auto_hunt_approval_required=False,
        slack_notify_clean_sweeps=False,
    )
    mock_provider_clean = MockQueryProvider(responses=[0, 0])
    scheduler_clean = HuntExecutionScheduler(
        settings=settings_clean,
        provider=mock_provider_clean,
        notify_fn=lambda blocks: notifications_executed.append(blocks),
    )

    staged_clean = scheduler_clean.stage_sweeps(hunt_id="H-0021", force=True)[0]
    # Staged notification should be skipped because auto_hunt_approval_required=False
    assert len(notifications_executed) == 0

    res_clean = scheduler_clean.execute_sweep(staged_clean.sweep_id)
    assert res_clean.ok
    assert res_clean.matched_count == 0
    # Clean execution notification should be skipped because slack_notify_clean_sweeps=False
    assert len(notifications_executed) == 0

    # 2. Execution with matches (> 0 hits) SHOULD notify even if clean_sweeps is False
    notifications_executed.clear()
    mock_provider_hits = MockQueryProvider(responses=[5, 5])
    scheduler_hits = HuntExecutionScheduler(
        settings=settings_clean,
        provider=mock_provider_hits,
        notify_fn=lambda blocks: notifications_executed.append(blocks),
    )
    staged_hits = scheduler_hits.stage_sweeps(hunt_id="H-0021", force=True)[0]
    res_hits = scheduler_hits.execute_sweep(staged_hits.sweep_id)
    assert res_hits.ok
    assert res_hits.matched_count == 5
    assert len(notifications_executed) == 1

    # 3. Clean run with slack_notify_clean_sweeps=True SHOULD notify
    notifications_executed.clear()
    settings_allow_clean = Settings(
        hecate_workspace=mock_workspace,
        query_provider="mock",
        auto_hunt_approval_required=False,
        slack_notify_clean_sweeps=True,
    )
    scheduler_allow_clean = HuntExecutionScheduler(
        settings=settings_allow_clean,
        provider=mock_provider_clean,
        notify_fn=lambda blocks: notifications_executed.append(blocks),
    )
    staged_allow = scheduler_allow_clean.stage_sweeps(hunt_id="H-0021", force=True)[0]
    res_allow = scheduler_allow_clean.execute_sweep(staged_allow.sweep_id)
    assert res_allow.ok
    assert res_allow.matched_count == 0
    assert len(notifications_executed) == 1


def test_explicit_lab_events_are_not_sent_to_adversary_triage(
    mock_workspace: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from hecate_runner.execution.safe_gate import SafeExecutionResult
    from hecate_runner.execution.triage_agent import FindingTriageAgent

    settings = Settings(hecate_workspace=mock_workspace, query_provider="mock")
    scheduler = HuntExecutionScheduler(settings=settings, provider=MockQueryProvider(responses=[]))
    staged = scheduler.stage_sweeps(hunt_id="H-0021", force=True)[0]
    monkeypatch.setattr(
        scheduler.gate,
        "execute_safely",
        lambda *a, **k: SafeExecutionResult(
            hunt_id="H-0021",
            target="splunk",
            outcome="hits_detected",
            matched_count=1,
            events=[
                {"_raw": '{"_hecate_synthetic": true, "Image": "/bin/sh"}'},
                {"_index": "hecate-synthetic", "_source": {"Image": "/usr/bin/curl"}},
                {"_index": "hecate-bas-lab", "_source": {"Image": "/usr/bin/nc"}},
            ],
        ),
    )
    monkeypatch.setattr(
        FindingTriageAgent,
        "triage",
        lambda *a, **k: pytest.fail("lab event reached adversary triage"),
    )
    result = scheduler.execute_sweep(staged.sweep_id, approver="test")
    assert result.triage_report is None
    assert "3 explicitly marked lab event(s) excluded from adversary triage" in result.detail
    assert scheduler.store.get_watermark("H-0021").last_matched_count == 1


def test_lab_only_hits_do_not_increment_production_hunt_counters(
    mock_workspace: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from hecate_runner.execution.safe_gate import SafeExecutionResult
    from hecate_runner.lifecycle import find_hunt_path, parse_hunt_frontmatter

    settings = Settings(hecate_workspace=mock_workspace, query_provider="mock")
    scheduler = HuntExecutionScheduler(settings=settings, provider=MockQueryProvider(responses=[]))
    staged = scheduler.stage_sweeps(hunt_id="H-0021", force=True)[0]
    monkeypatch.setattr(
        scheduler.gate,
        "execute_safely",
        lambda *a, **k: SafeExecutionResult(
            hunt_id="H-0021",
            target="splunk",
            outcome="hits_detected",
            matched_count=1,
            events=[{"_hecate_synthetic": True, "Image": "/bin/sh"}],
        ),
    )
    result = scheduler.execute_sweep(staged.sweep_id, approver="test")
    assert result.ok
    assert "no production finding was recorded" in result.detail.lower()
    assert scheduler.store.get_watermark("H-0021").last_matched_count == 1
    hunt_path = find_hunt_path(mock_workspace, "H-0021")
    assert hunt_path is not None
    metadata, _, _ = parse_hunt_frontmatter(hunt_path.read_text(encoding="utf-8"))
    assert metadata.get("findings_count", 0) == 0
    assert "last_executed_at" not in metadata
    from hecate_runner.slack_blocks import build_sweep_result_card

    assert "Lab Telemetry Only" in str(build_sweep_result_card(result))


def test_mixed_lab_and_production_hits_record_only_production_events(
    mock_workspace: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from types import SimpleNamespace

    from hecate_runner.execution import scheduler as scheduler_module
    from hecate_runner.execution.safe_gate import SafeExecutionResult
    from hecate_runner.execution.triage_agent import FindingTriageAgent

    settings = Settings(
        hecate_workspace=mock_workspace,
        query_provider="mock",
        auto_hunt_fusion_enabled=False,
        auto_hunt_pivots_enabled=False,
    )
    scheduler = HuntExecutionScheduler(settings=settings, provider=MockQueryProvider(responses=[]))
    staged = scheduler.stage_sweeps(hunt_id="H-0021", force=True)[0]
    monkeypatch.setattr(
        scheduler.gate,
        "execute_safely",
        lambda *a, **k: SafeExecutionResult(
            hunt_id="H-0021",
            target="splunk",
            outcome="hits_detected",
            matched_count=2,
            events=[
                {"_hecate_synthetic": True, "Image": "/tmp/lab-probe"},
                {"Image": "/usr/bin/suspicious"},
            ],
        ),
    )
    monkeypatch.setattr(
        FindingTriageAgent,
        "triage",
        lambda *a, **k: SimpleNamespace(
            finding_id=None,
            verdict="inconclusive",
            confidence=0.4,
            recommended_action="pivot",
            extracted_entities={},
            technique_matches=[],
            summary="test event",
            rationale="test only",
            reviewed_event_count=1,
            event_count=1,
        ),
    )
    monkeypatch.setattr(scheduler.store, "record_finding", lambda report: "FINDING-TEST")
    recorded: list[dict[str, object]] = []
    monkeypatch.setattr(
        scheduler_module,
        "record_hunt_execution",
        lambda *a, **kwargs: recorded.append(kwargs),
    )

    result = scheduler.execute_sweep(staged.sweep_id, approver="test")

    assert result.ok
    assert result.matched_count == 2  # raw SIEM total stays available for debugging
    assert len(recorded) == 1
    assert recorded[0]["matched_count"] == 1
    assert recorded[0]["events"] == [{"Image": "/usr/bin/suspicious"}]


def test_partial_lab_sample_is_not_written_as_production_findings(
    mock_workspace: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from hecate_runner.execution import scheduler as scheduler_module
    from hecate_runner.execution.safe_gate import SafeExecutionResult

    settings = Settings(hecate_workspace=mock_workspace, query_provider="mock")
    scheduler = HuntExecutionScheduler(settings=settings, provider=MockQueryProvider(responses=[]))
    staged = scheduler.stage_sweeps(hunt_id="H-0021", force=True)[0]
    monkeypatch.setattr(
        scheduler.gate,
        "execute_safely",
        lambda *a, **k: SafeExecutionResult(
            hunt_id="H-0021",
            target="splunk",
            outcome="hits_detected",
            matched_count=5,
            events=[{"_hecate_synthetic": True, "Image": "/tmp/lab-probe"}],
        ),
    )
    recorded: list[dict[str, object]] = []
    monkeypatch.setattr(
        scheduler_module,
        "record_hunt_execution",
        lambda *a, **kwargs: recorded.append(kwargs),
    )

    result = scheduler.execute_sweep(staged.sweep_id, approver="test")

    assert result.ok
    assert recorded == []
    assert "reported 5 match(es) but returned 1 event(s)" in result.detail
    assert "no production finding was recorded" in result.detail.lower()
    from hecate_runner.slack_blocks import build_sweep_result_card

    assert "Lab Sample; Remaining Matches Unclassified" in str(build_sweep_result_card(result))
