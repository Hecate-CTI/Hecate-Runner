import json
from datetime import UTC, datetime, timedelta
from unittest.mock import patch

import pytest
from typer.testing import CliRunner

from hecate_runner import cli
from hecate_runner.digests import collect_threat_hunting_metrics
from hecate_runner.metrics import CycleMetrics, MetricsStore
from hecate_runner.slack_blocks import build_ops_metrics_card, build_threat_hunting_digest_card


def record(store, outcome="draft_created", hunt_id="H-0001", rules=2, age=0, cost=0.25, at=None):
    cycle = CycleMetrics("test")
    cycle.sigma_rules_produced = rules
    data = cycle.to_record(outcome=outcome, hunt_id=hunt_id)
    data["started_at"] = ((at or datetime.now(UTC)) - timedelta(days=age)).isoformat()
    data["stages"].append({"stage": "sigma", "llm_calls": 1, "estimated_cost_usd": cost})
    store.append(data)
    return data


def test_digest_counts_drafts_and_records_rule_counts(tmp_path):
    store = MetricsStore(tmp_path / "metrics.jsonl")
    record(store)
    record(store, outcome="no_cti", hunt_id=None, rules=0)
    record(store, outcome="spacing_cooldown", hunt_id=None, rules=0)
    record(store, outcome="error", hunt_id=None, rules=0)
    record(store, hunt_id="H-0002", age=2, rules=3)
    summary = store.summary(days=1)
    assert summary["completed_cycles"] == 4
    assert summary["hunts_completed"] == 1
    assert summary["sigma_rules_produced"] == 2
    assert store.summary(days=7)["sigma_rules_produced"] == 5


def test_today_cost_uses_utc_midnight_and_selected_window_is_labeled(tmp_path):
    now = datetime(2026, 11, 9, 12, tzinfo=UTC)
    store = MetricsStore(tmp_path / "metrics.jsonl")
    with patch("hecate_runner.metrics.datetime") as clock:
        clock.now.return_value = now
        clock.fromisoformat.side_effect = datetime.fromisoformat
        record(store, cost=0.5, at=now)
        record(store, age=2, cost=1.5, hunt_id="H-0002", at=now)
        summary = store.summary(days=7)
    assert summary["total_cost_usd"] == 2.0
    assert summary["spend_today_usd"] == 0.5
    card = build_ops_metrics_card(summary)[0]["blocks"]
    assert "7-Day" in card[0]["text"]["text"]
    assert "Unavailable" in card[1]["fields"][2]["text"]


def test_unknown_and_partially_priced_usage_remain_unavailable(tmp_path):
    store = MetricsStore(tmp_path / "metrics.jsonl")
    record(store, cost=1)
    record(store, hunt_id="H-0002", cost=None)
    summary = store.summary()
    assert summary["total_cost_usd"] is None
    assert summary["spend_today_usd"] is None
    assert summary["stages"]["sigma"]["cost_usd"] is None
    assert "Unavailable" in str(build_ops_metrics_card(summary))


def test_legacy_rule_counts_are_unavailable_and_bad_records_are_skipped(tmp_path):
    store = MetricsStore(tmp_path / "metrics.jsonl")
    legacy = record(store)
    del legacy["sigma_rules_produced"]
    store.path.write_text("broken json\n" + json.dumps(legacy) + "\n")
    assert store.summary()["sigma_rules_produced"] is None


def test_digest_reports_delivery_failure(settings, monkeypatch):
    monkeypatch.setattr(cli, "Settings", lambda: settings)
    settings.slack_bot_token = "test-token"
    monkeypatch.setattr(
        "hecate_runner.commands.slack.notify_ops_metrics",
        lambda *a, **k: (False, "channel_not_found"),
    )
    result = CliRunner().invoke(cli.app, ["ops-digest"])
    assert result.exit_code == 1
    assert "channel_not_found" in result.output
    assert "posted to" not in result.output


def test_partially_priced_repeated_stage_cannot_look_fully_priced(tmp_path):
    store = MetricsStore(tmp_path / "metrics.jsonl")
    data = record(store)
    data["stages"].append({"stage": "sigma", "llm_calls": 1})
    store.path.write_text(json.dumps(data) + "\n")
    assert store.summary()["total_cost_usd"] is None


def test_legacy_llm_stage_without_usage_is_unpriced(tmp_path):
    store = MetricsStore(tmp_path / "metrics.jsonl")
    data = record(store)
    data["stages"] = [{"stage": "sigma_generation", "duration_ms": 10}]
    store.path.write_text(json.dumps(data) + "\n")
    assert store.summary()["total_cost_usd"] is None


def test_unreadable_history_is_unavailable_in_the_slack_card(tmp_path):
    path = tmp_path / "metrics.jsonl"
    path.mkdir()
    summary = MetricsStore(path).summary()
    card = str(build_ops_metrics_card(summary))
    assert "Unavailable" in card
    assert "None hunts" not in card
    assert "0 hunts" not in card
    assert "All sources idle" not in card
    assert "$0.00" not in card


def test_unreadable_history_is_unavailable_in_the_cli(settings, monkeypatch):
    monkeypatch.setattr(cli, "Settings", lambda: settings)
    settings.metrics_file.mkdir(parents=True)
    result = CliRunner().invoke(cli.app, ["ops-digest", "--no-post"])
    assert result.exit_code == 0, result.output
    # Assert the rendered table, independently of diagnostics on stderr.
    assert "Unavailable" in result.stdout
    assert "$0.00" not in result.stdout
    assert "None" not in result.stdout


@pytest.mark.parametrize("yesterday_cost,today_cost", [(100.0, 0.5), (None, 0.5), (1.0, None)])
def test_threat_hunting_digest_uses_utc_daily_spend_and_preserves_unknowns(
    settings, yesterday_cost, today_cost
):
    now = datetime(2026, 11, 23, 12, tzinfo=UTC)
    store = MetricsStore(settings.metrics_file)
    with patch("hecate_runner.metrics.datetime") as clock:
        clock.now.return_value = now
        clock.fromisoformat.side_effect = datetime.fromisoformat
        record(store, at=now.replace(hour=0) - timedelta(seconds=1), cost=yesterday_cost)
        record(store, at=now, cost=today_cost, hunt_id="H-0002")
        data = collect_threat_hunting_metrics(settings)
    assert data["spend_today_usd"] == today_cost
    assert data["budget_pct"] == ("2.5%" if today_cost is not None else "Unavailable")
    card = str(build_threat_hunting_digest_card(data))
    if today_cost is None:
        assert "Unavailable" in card
        assert "$0.00" not in card
    else:
        assert "$0.50" in card


def test_threat_hunting_digest_respects_zero_budget(settings):
    settings.daily_budget_usd = 0
    record(MetricsStore(settings.metrics_file), cost=0.5)
    data = collect_threat_hunting_metrics(settings)
    assert data["daily_budget_usd"] == 0
    assert data["budget_pct"] == "Unavailable"


def test_threat_hunting_digest_preserves_unreadable_history(settings):
    settings.metrics_file.mkdir(parents=True)
    data = collect_threat_hunting_metrics(settings)
    assert data["spend_today_usd"] is None
    assert data["budget_pct"] == "Unavailable"
    assert "Unavailable" in str(build_threat_hunting_digest_card(data))
