"""Accuracy and bounded-read contracts for history reporting."""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from hecate_runner import metrics
from hecate_runner.metrics import MetricsStore

NOW = datetime(2026, 11, 23, 12, 30, tzinfo=UTC)


@pytest.fixture(autouse=True)
def clock(monkeypatch):
    class Clock(datetime):
        @classmethod
        def now(cls, tz=None):
            assert tz is UTC
            return NOW

    monkeypatch.setattr(metrics, "datetime", Clock)


def cycle(hunt="H-0001", at=None, cost=0.25, source="rss"):
    return {
        "started_at": (at or NOW).isoformat(),
        "source": source,
        "outcome": "draft_created",
        "hunt_id": hunt,
        "sigma_rules_produced": 1,
        "stages": [
            {
                "stage": "sigma_generation",
                "duration_ms": 100,
                "llm_calls": 1,
                "input_tokens": 10,
                "output_tokens": 5,
                "llm_duration_ms": 90,
                "estimated_cost_usd": cost,
                "models": ["fixture-model"],
            }
        ],
    }


class HistoryReader:
    """A real file that forbids whole-file reads and can inject concurrent I/O."""

    def __init__(self, handle, *, append=None, fail_after_first=False):
        self.handle = handle
        self.append = append
        self.fail_after_first = fail_after_first
        self.reads = 0

    def __enter__(self):
        return self

    def __exit__(self, *args):
        self.handle.close()

    def fileno(self):
        return self.handle.fileno()

    def read(self, *args):
        pytest.fail("Reporting must not read the entire history into memory")

    def readlines(self, *args):
        pytest.fail("Reporting must not retain all history lines")

    def readline(self, size=-1):
        if self.reads and self.fail_after_first:
            raise OSError("fixture read failure")
        self.reads += 1
        line = self.handle.readline(size)
        if self.append is not None:
            callback, self.append = self.append, None
            callback()
        return line


def track_history(monkeypatch, path, **reader_options):
    original = Path.open
    opened = []

    def open_file(self, *args, **kwargs):
        handle = original(self, *args, **kwargs)
        if self == path:
            opened.append(self)
            return HistoryReader(handle, **reader_options)
        return handle

    monkeypatch.setattr(Path, "open", open_file)
    return opened


@pytest.mark.parametrize("report", ["summary", "aggregate"])
def test_history_is_opened_once_and_streamed(tmp_path, monkeypatch, report):
    store = MetricsStore(tmp_path / "metrics.jsonl")
    for i in range(10):
        store.append(cycle(hunt=f"H-{i:04}"))
    opened = track_history(monkeypatch, store.path)
    output = getattr(store, report)()
    assert opened == [store.path]
    if report == "summary":
        assert output["completed_cycles"] == 10
        assert output["total_cost_usd"] == 2.5
        assert output["spend_today_usd"] == 2.5
    else:
        assert output[0]["cycles"] == 10


def test_one_window_for_cycle_counts_usage_and_daily_spend(tmp_path):
    store = MetricsStore(tmp_path / "metrics.jsonl")
    midnight = NOW.replace(hour=0, minute=0)
    cutoff = NOW - timedelta(days=2)
    samples = [
        (cutoff, 1),
        (cutoff - timedelta(microseconds=1), 100),
        (NOW, 2),
        (NOW + timedelta(microseconds=1), None),
        (midnight, 3),
        (midnight - timedelta(microseconds=1), 4),
        (datetime.fromisoformat("2026-11-23T01:00:00+02:00"), 5),
        (midnight.replace(tzinfo=None), 6),
    ]
    # History order is not necessarily chronological (backfills and imports).
    for i, (at, cost) in reversed(list(enumerate(samples))):
        store.append(cycle(hunt=f"H-{i:04}", at=at, cost=cost))
    summary = store.summary(days=2)
    assert summary["completed_cycles"] == summary["hunts_completed"] == 6
    assert summary["sigma_rules_produced"] == summary["total_llm_calls"] == 6
    assert summary["total_input_tokens"] == 60
    assert summary["total_cost_usd"] == 21
    assert summary["spend_today_usd"] == 11


def test_source_filter_and_explicit_since_remain_supported(tmp_path):
    store = MetricsStore(tmp_path / "metrics.jsonl")
    store.append(cycle(source="otx"))
    store.append(cycle(source="OTX", at=NOW - timedelta(days=1)))
    store.append(cycle(source="rss"))
    store.append(cycle(source="otx", at=NOW - timedelta(days=3)))
    rows = store.aggregate(days=0, since=NOW - timedelta(days=2), source="OtX")
    assert {row["source"] for row in rows} == {"otx", "OTX"}
    assert sum(row["cycles"] for row in rows) == 2
    assert sum(row["llm_calls"] for row in rows) == 2


@pytest.mark.parametrize("report", ["summary", "aggregate"])
def test_concurrent_appends_are_deferred_to_the_next_report(tmp_path, monkeypatch, report):
    store = MetricsStore(tmp_path / "metrics.jsonl")
    store.append(cycle(cost=1))
    with monkeypatch.context() as context:
        track_history(
            context, store.path, append=lambda: store.append(cycle(hunt="H-0002", cost=2))
        )
        first = getattr(store, report)()
    second = getattr(store, report)()
    if report == "summary":
        assert first["completed_cycles"] == 1
        assert first["total_cost_usd"] == first["spend_today_usd"] == 1
        assert second["completed_cycles"] == 2
        assert second["total_cost_usd"] == second["spend_today_usd"] == 3
    else:
        assert first[0]["cycles"] == 1
        assert second[0]["cycles"] == 2


def test_malformed_and_truncated_lines_do_not_hide_later_valid_records(tmp_path, caplog):
    store = MetricsStore(tmp_path / "metrics.jsonl")
    invalid = [None, [], 3, {}, {"started_at": 5}]
    store.path.write_bytes(
        b"not json\n"
        + b"\xff\n"
        + b"".join((json.dumps(value) + "\n").encode() for value in invalid)
    )
    store.append(cycle(source="Été"))
    with store.path.open("ab") as handle:
        handle.write(b'{"started_at":')
    summary = store.summary()
    assert summary["completed_cycles"] == 1
    assert summary["total_cost_usd"] == 0.25
    assert summary["active_sources"] == ["Été"]
    assert "Skipping malformed metrics line" in caplog.text


def test_invalid_stage_is_not_partially_added_to_usage_totals(tmp_path):
    store = MetricsStore(tmp_path / "metrics.jsonl")
    broken = cycle()
    broken["stages"].append({"stage": "sigma_generation", "duration_ms": "not-a-number"})
    store.append(broken)
    store.append(cycle(hunt="H-0002", cost=1))
    summary = store.summary()
    # The cycle is recorded, but its malformed stage measurements cannot count.
    assert summary["completed_cycles"] == 2
    assert summary["total_cost_usd"] == summary["spend_today_usd"] == 1
    assert summary["total_llm_calls"] == 1
    assert store.aggregate()[0]["cycles"] == 1


@pytest.mark.parametrize("report", ["summary", "aggregate"])
@pytest.mark.parametrize("failure", ["open", "mid_read"])
def test_io_failure_does_not_publish_partial_totals(tmp_path, monkeypatch, caplog, report, failure):
    store = MetricsStore(tmp_path / "metrics.jsonl")
    store.append(cycle())
    store.append(cycle(hunt="H-0002"))
    if failure == "open":

        def fail_open(*args, **kwargs):
            raise PermissionError("fixture permission denied")

        monkeypatch.setattr(Path, "open", fail_open)
    else:
        track_history(monkeypatch, store.path, fail_after_first=True)
    output = getattr(store, report)()
    if report == "summary":
        assert output["completed_cycles"] == 0
        assert output["total_cost_usd"] == 0
    else:
        assert output == []
    assert "Could not read" in caplog.text


@pytest.mark.parametrize("exists", [True, False])
def test_empty_or_missing_history(tmp_path, exists):
    store = MetricsStore(tmp_path / "metrics.jsonl")
    if exists:
        store.path.touch()
    summary = store.summary()
    assert summary["completed_cycles"] == summary["hunts_completed"] == 0
    assert summary["total_cost_usd"] == summary["spend_today_usd"] == 0
    assert summary["stages"] == {}
    assert store.aggregate() == []


def test_last_record_without_newline_is_read(tmp_path):
    store = MetricsStore(tmp_path / "metrics.jsonl")
    store.path.write_text(json.dumps(cycle(source="Été")), encoding="utf-8")
    assert store.summary()["active_sources"] == ["Été"]


@pytest.mark.parametrize("days", [0, -1])
def test_nonpositive_summary_window_is_rejected(tmp_path, monkeypatch, days):
    store = MetricsStore(tmp_path / "metrics.jsonl")
    opened = track_history(monkeypatch, store.path)
    with pytest.raises(ValueError, match="days must be positive"):
        store.summary(days=days)
    assert not opened
