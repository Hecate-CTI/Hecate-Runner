"""Tests for historical production dry-run backtesting, noise gate, and CLI."""

from __future__ import annotations

import json
import os
from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest.mock import MagicMock

import pytest
from typer.testing import CliRunner

from hecate_runner.backtest import (
    HuntBacktestReport,
    backtest_hunt,
    backtest_report_path,
    format_backtest_slack_summary,
    load_backtest_report,
    render_backtest_markdown,
    save_backtest_report,
)
from hecate_runner.cli import app
from hecate_runner.config import Settings
from hecate_runner.deploy_safety import live_deploy_blockers
from hecate_runner.query_execution import MockQueryProvider, QueryResult

runner = CliRunner()


def _seed_hunt(
    workspace: Path,
    hunt_id: str = "H-0500",
    *,
    queries: dict[str, str] | None = None,
) -> Path:
    hunt_dir = workspace / "hunts" / "2026" / "Q4"
    hunt_dir.mkdir(parents=True, exist_ok=True)
    hunt_path = hunt_dir / f"{hunt_id}.md"
    hunt_path.write_text(
        f"---\nid: {hunt_id}\ntitle: Backtest Fixture\nstatus: active\nreadiness: lab_validated\npublish_check: pass\n---\n\n# Body\n",
        encoding="utf-8",
    )
    q_dir = workspace / "queries" / hunt_id
    q_dir.mkdir(parents=True, exist_ok=True)
    for name, body in (
        queries
        or {
            "proc__curl_pipe.spl": 'Image="*/curl" CommandLine="*| bash*"',
            "proc__curl_pipe.eql": 'process where process.name == "curl"',
        }
    ).items():
        (q_dir / name).write_text(body, encoding="utf-8")
        (q_dir / name).with_suffix(".yml").write_text("title: fixture\n", encoding="utf-8")
    return hunt_path


def test_backtest_clean_zero_and_low_volume_persist_and_format(tmp_path: Path) -> None:
    _seed_hunt(tmp_path, "H-0501")
    provider = MockQueryProvider(responses=[0])
    settings = Settings(_env_file=None, hecate_workspace=tmp_path, query_provider="splunk")

    report = backtest_hunt(
        "H-0501",
        tmp_path,
        settings=settings,
        provider=provider,
        days=7,
        max_daily_hits=25.0,
    )

    assert report.ok is True
    assert report.verdict == "clean"
    assert report.total_hits == 0
    assert report.queries_evaluated == 2
    assert all(r.signal_tier == "zero_hits" for r in report.rules)

    saved = load_backtest_report(tmp_path, "H-0501")
    assert saved is not None
    assert saved.verdict == "clean"
    assert backtest_report_path(tmp_path, "H-0501").exists()
    assert "*Backtest:* ✅ `clean`" in format_backtest_slack_summary(tmp_path, "H-0501")


def test_backtest_noisy_rule_extracts_top_entities_and_exclusion_proposals(
    tmp_path: Path,
) -> None:
    _seed_hunt(
        tmp_path,
        "H-0502",
        queries={"proc__noisy.spl": 'Image="*/sh"'},
    )
    sample_events = [
        {
            "host": "build-runner-01",
            "user": "svc-ci",
            "process": "/bin/sh",
            "parent_process": "/usr/bin/gitlab-runner",
        }
        for _ in range(8)
    ] + [
        {
            "host": "app-02",
            "user": "alice",
            "process": "/bin/sh",
            "parent_process": "/usr/sbin/sshd",
        }
        for _ in range(2)
    ]

    provider = MagicMock()
    provider.name = "splunk"
    provider.configuration_errors.return_value = []
    provider.execute.side_effect = [
        QueryResult(
            outcome="executed",
            provider="splunk",
            row_count=1,
            detail=json.dumps([{"count": 350}]),
            events=[{"count": 350}],
        ),
        QueryResult(
            outcome="executed",
            provider="splunk",
            row_count=len(sample_events),
            detail="[]",
            events=sample_events,
        ),
    ]

    report = backtest_hunt(
        "H-0502",
        tmp_path,
        provider=provider,
        days=7,
        max_daily_hits=25.0,
    )

    assert report.ok is False
    assert report.verdict == "noisy"
    assert report.total_hits == 350
    assert report.max_rule_daily_hit_rate == 50.0
    rule = report.rules[0]
    assert rule.signal_tier == "elevated_noise"
    assert rule.top_users[0].value == "svc-ci"
    assert rule.top_users[0].count == 8
    assert rule.top_hosts[0].value == "build-runner-01"
    assert rule.top_parent_processes[0].value == "gitlab-runner"
    assert any(
        s.dimension == "user" and s.value == "svc-ci" and s.proposal_only is True
        for s in rule.exclusion_suggestions
    )
    md = render_backtest_markdown([report])
    assert "Exclusion Proposals (H-0502)" in md
    assert "svc-ci" in md


def test_backtest_elastic_detects_ceiling_truncation_as_noisy(tmp_path: Path) -> None:
    _seed_hunt(
        tmp_path,
        "H-0503",
        queries={"proc__broad.eql": 'process where process.name == "bash"'},
    )
    events = [
        {
            "_source": {
                "host": {"name": "k3s-worker-01"},
                "user": {"name": "monitor-bot"},
                "process": {"name": "bash", "parent": {"name": "cron"}},
            }
        }
        for _ in range(200)
    ]
    provider = MagicMock()
    provider.name = "elastic"
    provider.configuration_errors.return_value = []
    provider.execute.return_value = QueryResult(
        outcome="executed",
        provider="elastic",
        row_count=200,
        detail="[]",
        events=events,
    )

    report = backtest_hunt(
        "H-0503",
        tmp_path,
        provider=provider,
        days=7,
        max_daily_hits=25.0,
    )

    assert report.verdict == "noisy"
    assert report.rules[0].count_truncated is True
    assert report.rules[0].top_hosts[0].value == "k3s-worker-01"
    assert report.rules[0].top_users[0].value == "monitor-bot"


def test_backtest_deploy_safety_noise_gate_and_require_backtest_env(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from hecate_runner.source_review import approve_source_review, inspect_source_review

    _seed_hunt(tmp_path, "H-0504")
    path = next(tmp_path.rglob("H-0504.md"))
    path.write_text(
        path.read_text().replace("status: active", "status: active\nreview_decision: approved")
    )
    approve_source_review(
        tmp_path, "H-0504", digest=inspect_source_review(tmp_path, "H-0504"), reviewer="fixture"
    )

    # Default require_backtest=False allows deployment when no backtest has run yet.
    monkeypatch.delenv("HECATE_RUNNER_REQUIRE_BACKTEST", raising=False)
    assert live_deploy_blockers(tmp_path, "H-0504") == []

    # Enabling HECATE_RUNNER_REQUIRE_BACKTEST fails closed until a clean backtest exists.
    monkeypatch.setenv("HECATE_RUNNER_REQUIRE_BACKTEST", "true")
    blockers = live_deploy_blockers(tmp_path, "H-0504")
    assert any("backtest required" in b for b in blockers)

    # Fresh clean backtest satisfies the gate.
    save_backtest_report(
        tmp_path,
        HuntBacktestReport(
            hunt_id="H-0504",
            provider="elastic",
            window_days=7,
            max_daily_hits=25.0,
            verdict="clean",
            total_hits=3,
            max_rule_daily_hit_rate=0.43,
            queries_evaluated=1,
        ),
    )
    assert live_deploy_blockers(tmp_path, "H-0504") == []

    # Fresh noisy backtest blocks live deploy EVEN when HECATE_RUNNER_REQUIRE_BACKTEST=false.
    monkeypatch.setenv("HECATE_RUNNER_REQUIRE_BACKTEST", "false")
    save_backtest_report(
        tmp_path,
        HuntBacktestReport(
            hunt_id="H-0504",
            provider="elastic",
            window_days=7,
            max_daily_hits=25.0,
            verdict="noisy",
            total_hits=500,
            max_rule_daily_hit_rate=71.43,
            queries_evaluated=1,
        ),
    )
    noisy_blockers = live_deploy_blockers(tmp_path, "H-0504")
    assert any("backtest failed noise gate" in b for b in noisy_blockers)

    # Stale clean report is rejected when HECATE_RUNNER_REQUIRE_BACKTEST=true.
    monkeypatch.setenv("HECATE_RUNNER_REQUIRE_BACKTEST", "true")
    stale_time = (datetime.now(UTC) - timedelta(days=14)).isoformat()
    save_backtest_report(
        tmp_path,
        HuntBacktestReport(
            hunt_id="H-0504",
            provider="elastic",
            window_days=7,
            max_daily_hits=25.0,
            verdict="clean",
            executed_at=stale_time,
        ),
    )
    stale_blockers = live_deploy_blockers(tmp_path, "H-0504")
    assert any("older than" in b for b in stale_blockers)


def test_backtest_cli_dry_run_and_fail_on_noisy(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _seed_hunt(tmp_path, "H-0505")
    monkeypatch.setenv("HECATE_WORKSPACE", str(tmp_path))
    monkeypatch.setenv("HECATE_RUNNER_QUERY_PROVIDER", "mock")

    out_json = tmp_path / "bt.json"
    out_md = tmp_path / "bt.md"
    dry_res = runner.invoke(
        app,
        [
            "backtest",
            "H-0505",
            "--provider",
            "mock",
            "--dry-run",
            "--format",
            "json",
            "--output-json",
            str(out_json),
            "--output-markdown",
            str(out_md),
        ],
    )
    assert dry_res.exit_code == 0, dry_res.output
    parsed = json.loads(out_json.read_text(encoding="utf-8"))
    assert parsed["verdict"] == "dry_run"
    assert "Hecate Production Dry-Run Backtest Report" in out_md.read_text(encoding="utf-8")

    # Simulate noisy volume with --fail-on-noisy via HECATE_MOCK_QUERY_ROWS.
    monkeypatch.setenv("HECATE_MOCK_QUERY_ROWS", "500")
    try:
        noisy_res = runner.invoke(
            app,
            [
                "backtest",
                "H-0505",
                "--provider",
                "mock",
                "--days",
                "7",
                "--max-daily-hits",
                "10",
                "--fail-on-noisy",
            ],
        )
        assert noisy_res.exit_code == 1
        assert "noisy" in noisy_res.output.lower()
    finally:
        os.environ.pop("HECATE_MOCK_QUERY_ROWS", None)


def test_build_draft_card_surfaces_cached_backtest_badge(tmp_path: Path) -> None:
    from hecate_runner.orchestrator import RunResult
    from hecate_runner.slack_blocks import build_draft_card

    hunt_path = _seed_hunt(tmp_path, "H-0506")
    save_backtest_report(
        tmp_path,
        HuntBacktestReport(
            hunt_id="H-0506",
            provider="elastic",
            window_days=7,
            max_daily_hits=25.0,
            verdict="clean",
            total_hits=4,
            max_rule_daily_hit_rate=0.57,
            queries_evaluated=1,
        ),
    )
    cards = build_draft_card(
        RunResult(outcome="draft_created", hunt_id="H-0506", draft_path=hunt_path)
    )
    text_blob = json.dumps(cards, ensure_ascii=False)
    assert "*Backtest:* ✅ `clean`" in text_blob
    assert "4 hits / 7d" in text_blob
