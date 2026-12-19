"""Draft-time lab hit probe."""

from __future__ import annotations

from pathlib import Path

from hecate_runner.lab_hits import (
    format_lab_probe_slack,
    probe_lab_hits,
)
from hecate_runner.query_execution import MockQueryProvider


def test_probe_rejects_mock_provider_as_error(tmp_path: Path) -> None:
    query_dir = tmp_path / "queries"
    query_dir.mkdir()
    (query_dir / "rule.kql").write_text("DeviceProcessEvents | where FileName =~ 'a.exe'\n")

    report = probe_lab_hits("H-0001", query_dir, provider_name="mock")

    assert report.status == "error"
    assert "forbidden" in report.detail.lower()
    assert report.results == []


def test_probe_miss_on_configured_mock(tmp_path: Path) -> None:
    query_dir = tmp_path / "queries"
    query_dir.mkdir()
    (query_dir / "rule.spl").write_text("index=main sourcetype=WinEventLog | search EventCode=1\n")

    report = probe_lab_hits(
        "H-0001",
        query_dir,
        provider=MockQueryProvider(responses=[0]),
        window_days=1,
    )

    assert report.status == "miss"
    assert report.total_hits == 0
    assert report.queries_run == 1
    assert report.results[0].outcome == "miss"
    assert report.results[0].hits == 0
    assert report.window_days == 1


def test_probe_hit_counts(tmp_path: Path) -> None:
    query_dir = tmp_path / "queries"
    query_dir.mkdir()
    (query_dir / "a.spl").write_text("index=main | search foo\n")
    (query_dir / "b.spl").write_text("index=main | search bar\n")

    # COUNT-FIRST: one response per query (no raw fetch when count is used).
    report = probe_lab_hits(
        "H-0002",
        query_dir,
        provider=MockQueryProvider(responses=[3, 0]),
        window_days=2,
    )

    assert report.status == "hit"
    assert report.total_hits == 3
    assert report.queries_run == 2
    outcomes = {r.query_file: r.outcome for r in report.results}
    assert outcomes["a.spl"] == "hit"
    assert outcomes["b.spl"] == "miss"


def test_probe_overmatch(tmp_path: Path) -> None:
    query_dir = tmp_path / "queries"
    query_dir.mkdir()
    (query_dir / "broad.spl").write_text("index=main\n")

    report = probe_lab_hits(
        "H-0003",
        query_dir,
        provider=MockQueryProvider(responses=[500]),
        window_days=1,
        max_auto_fetch=200,
    )

    assert report.status == "overmatch"
    assert report.total_hits == 500
    assert report.results[0].outcome == "overmatch"


def test_probe_no_query_files(tmp_path: Path) -> None:
    query_dir = tmp_path / "queries"
    query_dir.mkdir()
    (query_dir / "rule.yml").write_text("title: only sigma\n")

    report = probe_lab_hits(
        "H-0004",
        query_dir,
        provider=MockQueryProvider(responses=[1]),
    )

    assert report.status == "skipped"
    assert "no native query" in report.detail.lower()


def test_format_lab_probe_slack_miss() -> None:
    text = format_lab_probe_slack(
        {
            "status": "miss",
            "provider": "sentinel",
            "window_days": 1,
            "total_hits": 0,
        }
    )
    assert "miss" in text
    assert "`sentinel`" in text
    assert "1d" in text


def test_format_lab_probe_slack_skips_empty_status() -> None:
    assert format_lab_probe_slack(None) == ""
    assert format_lab_probe_slack({"status": ""}) == ""


def test_format_lab_probe_slack_calls_out_forbidden_mock() -> None:
    text = format_lab_probe_slack(
        {
            "status": "error",
            "provider": "mock",
            "detail": "mock query provider is forbidden — configure a real SIEM backend",
        }
    )
    assert "FORBIDDEN" in text
    assert "mock" in text.lower()


def test_missing_index_and_miss_are_incomplete(tmp_path, monkeypatch):
    import httpx

    from hecate_runner.query_execution import ElasticQueryProvider

    monkeypatch.setenv("ELASTIC_API_KEY", "fixture")
    provider = ElasticQueryProvider(
        env_overrides={
            "ELASTIC_URL": "https://example.test",
            "ELASTIC_INDEX": "lab",
        }
    )
    (tmp_path / "missing.eql").write_text("file where true")
    (tmp_path / "present.eql").write_text("network where true")

    def respond(client, url, *, json, **kwargs):
        request = httpx.Request("POST", url)
        if json["query"].startswith("file"):
            return httpx.Response(
                404, request=request, json={"error": {"type": "index_not_found_exception"}}
            )
        return httpx.Response(200, request=request, json={"hits": {"events": []}})

    monkeypatch.setattr(httpx.Client, "post", respond)
    report = probe_lab_hits("H-0073", tmp_path, provider=provider)
    assert (report.status, report.execution, report.coverage) == (
        "incomplete",
        "incomplete",
        "missing_source",
    )
    assert report.finding == "no_matches_in_completed_queries"
    assert [(r.query_file, r.outcome) for r in report.results] == [
        ("missing.eql", "error"),
        ("present.eql", "miss"),
    ]
    assert "incomplete" in format_lab_probe_slack(report)


def test_empty_and_capped_files_do_not_become_misses(tmp_path):
    (tmp_path / "a.spl").touch()
    (tmp_path / "b.spl").write_text("index=main")
    provider = MockQueryProvider()
    report = probe_lab_hits("H-0001", tmp_path, provider=provider, max_queries=1)
    assert report.status == "skipped"
    assert report.queries_run == provider.call_count == 0
    report = probe_lab_hits("H-0001", tmp_path, provider=provider)
    assert report.status == "incomplete"
    assert report.queries_run == 1
