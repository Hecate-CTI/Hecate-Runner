"""All network replies here are fakes. Real coverage lives in elastic_backtest_lab."""

import json
import os
import secrets

import httpx
import pytest
from typer.testing import CliRunner

from hecate_runner.cli import app
from tests.test_report_pack import approve, check

pytest_plugins = ("tests.test_hunt_trials",)


def invoke(*args):
    return CliRunner().invoke(app, ["backtest", "H-0001", "--report-hunts", "--live", *args])


@pytest.fixture
def approved(ws, monkeypatch):
    check(ws, tested=False)
    approve(ws)
    monkeypatch.setenv("ELASTIC_URL", "https://search.invalid")
    monkeypatch.setenv("ELASTIC_INDEX", "synthetic-test")
    monkeypatch.setenv("ELASTIC_API_KEY", secrets.token_urlsafe(18))
    return ws


def fake(monkeypatch, case):
    calls = []

    def send(self, request):
        body = json.loads(request.content)
        calls.append((request, body))
        assert request.method == "POST" and request.extensions["timeout"]["read"] <= 60
        if case == "absent index":
            return httpx.Response(404, json={"error": {"type": "index_not_found_exception"}})
        if case == "error":
            return httpx.Response(403, json={"error": os.environ["ELASTIC_API_KEY"]})
        if request.url.path.endswith("/_field_caps"):
            fields = request.url.params["fields"].split(",")
            assert set(fields) == {"@timestamp", "event.category", "process.name"}
            types = {f: ("date" if f == "@timestamp" else "keyword") for f in fields}
            if case == "wrong type":
                types["process.name"] = "long"
            if case == "missing":
                del types["process.name"]
            reply = {"fields": {f: {t: {"type": t, "searchable": True}} for f, t in types.items()}}
        elif request.url.path.endswith("/_search"):
            assert body["size"] == 0
            assert "process" in json.dumps(body) and "one.exe" not in json.dumps(body)
            reply = {
                "_shards": {"failed": 0},
                "timed_out": False,
                "hits": {"total": {"value": int(case != "no data"), "relation": "eq"}},
            }
            if case == "partial probe":
                reply["_shards"]["failed"] = 1
        else:
            assert request.url.path.endswith("/_eql/search")
            if case == "unmapped":
                return httpx.Response(
                    400,
                    json={
                        "error": {
                            "type": "verification_exception",
                            "reason": "Unknown column [process.name], did you mean [private.field]?",
                        }
                    },
                )
            events = (
                []
                if case == "no matches"
                else [
                    {
                        "_source": {
                            "host.name": f"private-host-{i}",
                            "host.id": f"machine-id-{i}",
                            "user.name": "private-user",
                            "user.id": "1000",
                            "source.ip": "192.0.2.4",
                            "message": "private-log",
                            "token": os.environ["ELASTIC_API_KEY"],
                        }
                    }
                    for i in range(7)
                ]
            )
            reply = {
                "is_partial": case == "partial",
                "is_running": False,
                "hits": {"events": events},
            }
        return httpx.Response(200, json=reply)

    monkeypatch.setattr(httpx.HTTPTransport, "handle_request", send)
    return calls


@pytest.mark.parametrize(
    ("case", "status", "requests"),
    [
        ("absent index", "cannot run", 1),
        ("unmapped", "cannot run", 3),
        ("wrong type", "cannot run", 1),
        ("missing", "cannot run", 1),
        ("no data", "no data", 2),
        ("no matches", "no matches", 3),
        ("matches", "matches", 3),
        ("too noisy", "too noisy", 3),
        ("partial", "incomplete", 3),
        ("partial probe", "incomplete", 2),
        ("cap", "incomplete", 3),
        ("error", "error", 1),
    ],
)
def test_private_backtest(approved, case, status, requests, monkeypatch):
    calls = fake(monkeypatch, case)

    def no_model(*args, **kwargs):
        pytest.fail("Backtests must never construct or call a local or cloud model")

    monkeypatch.setattr("hecate_agent.core.llm_provider.create_provider", no_model)
    monkeypatch.setattr("hecate_agent.core.data_rules.effective_provider", no_model)
    run = invoke(
        "--days",
        "1",
        "--max-results",
        "7" if case == "cap" else "20",
        "--max-daily-hits",
        "1" if case == "too noisy" else "20",
    )
    assert status in run.output, run.output
    if case == "cap":
        assert "matches>=7" in run.output
    assert len(calls) == requests
    [file] = (approved / ".hecate" / "report-backtests").glob("*.json")
    assert file.stat().st_mode & 0o077 == 0
    doc = file.read_text()
    [result] = json.loads(doc)["results"]
    assert result["status"] == status
    if case in {"absent index", "unmapped"}:
        expected = (
            "index was missing" if case == "absent index" else "unmapped fields: process.name"
        )
        assert expected in result["detail"] and expected in run.output
        assert "private.field" not in run.output + doc
    if case in {"matches", "too noisy", "cap"}:
        assert (result["matches"], result["hosts"], result["accounts"]) == (7, 7, 7)
    assert not (approved / ".hecate" / "backtests" / "H-0001.json").exists()
    for private in (
        os.environ["ELASTIC_API_KEY"],
        "private-host",
        "private-user",
        "private-log",
        "192.0.2.4",
    ):
        assert private not in run.output + doc
    if case == "matches":
        start = calls[0][1]["index_filter"]
        assert start in calls[1][1]["query"]["bool"]["filter"]
        assert start == calls[2][1]["filter"]
        assert calls[2][1]["size"] == 20


def test_event_display_is_opt_in_and_never_persists(approved, monkeypatch):
    fake(monkeypatch, "matches")
    run = invoke("--show-events")
    assert "private-host-0" in run.output and os.environ["ELASTIC_API_KEY"] not in run.output
    assert (
        "private-user" in run.output
        and "machine-id-" not in run.output
        and "user.id" not in run.output
    )
    [file] = (approved / ".hecate" / "report-backtests").glob("*.json")
    assert "private-host" not in file.read_text()


def test_unapproved_or_changed_hunts_stop_locally(ws, monkeypatch):
    calls = fake(monkeypatch, "matches")
    check(ws, tested=False)
    assert "cannot run" in invoke().output
    approve(ws)
    (ws / "queries/H-0001/hunt.eql").write_text("any where true")
    assert "cannot run" in invoke().output
    assert not calls


@pytest.mark.parametrize(
    "args",
    [
        [],
        ["--dry-run"],
        ["--live", "--days", "8"],
        ["--live", "--max-results", "1001"],
        ["--live", "--provider", "mock"],
    ],
)
def test_live_reports_need_explicit_bounded_elastic(approved, monkeypatch, args):
    calls = fake(monkeypatch, "matches")
    run = CliRunner().invoke(app, ["backtest", "H-0001", "--report-hunts", *args])
    assert run.exit_code and not calls


def test_probes_require_each_positive_step_and_ignore_words_in_literals():
    from hecate_runner.report_backtest import event_filters

    probes = event_filters(
        'sequence by host.id [process where event.type == "start" and process.name == "file where"] [any where event.dataset == "demo.audit"]'
    )
    assert len(probes) == 2
    assert "start" in str(probes[0]) and "demo.audit" in str(probes[1])
    assert "file where" not in str(probes)


def test_alternatives_in_detection_do_not_erase_the_required_type_or_dataset():
    from hecate_runner.report_backtest import event_filters

    [probe] = event_filters(
        'any where event.dataset == "demo.log" and (process.name == "left" or process.name == "right")'
    )
    assert "demo.log" in str(probe) and "left" not in str(probe)
    [probe] = event_filters('process where event.type == "start" and not process.name == "ignore"')
    assert "start" in str(probe) and "ignore" not in str(probe)


def test_any_event_alternatives_are_not_accidentally_conjoined():
    from hecate_runner.report_backtest import event_filters

    [probe] = event_filters(
        'any where (event.category == "file" and file.name == "a") or (event.category == "process" and process.name == "b")'
    )
    assert len(probe[0]["bool"]["should"]) == 2
    assert "file.name" not in str(probe)


def test_no_result_from_one_hunt_can_hide_another(approved, monkeypatch):
    calls = fake(monkeypatch, "matches")
    run = CliRunner().invoke(app, ["backtest", "H-0002,H-0001,H-0002", "--report-hunts", "--live"])
    assert len(calls) == 3
    assert (
        run.output.count("H-0002 | cannot run") == 1 and run.output.count("H-0001 | matches") == 1
    )
    [file] = (approved / ".hecate" / "report-backtests").glob("*.json")
    assert [r["status"] for r in json.loads(file.read_text())["results"]] == [
        "cannot run",
        "matches",
    ]


def test_report_records_exact_window_and_uses_verified_text(approved, monkeypatch):
    calls = fake(monkeypatch, "matches")
    invoke()
    [file] = (approved / ".hecate" / "report-backtests").glob("*.json")
    [row] = json.loads(file.read_text())["results"]
    assert row["window"] == calls[-1][1]["filter"]["range"]["@timestamp"]
    assert calls[-1][1]["query"] == (approved / "queries/H-0001/hunt.eql").read_text()


def test_sequence_stops_before_eql_if_one_step_has_no_data(monkeypatch):
    from hecate_runner.query_execution import ProposedQuery
    from hecate_runner.report_backtest import ReportProvider
    from tests.test_elastic_backtest import CONFIG, SEQ

    requests = []

    def send(self, request):
        requests.append(request.url.path)
        if request.url.path.endswith("_field_caps"):
            fields = request.url.params["fields"].split(",")
            assert set(fields) == {"@timestamp", "host.id", "event.category"}
            return httpx.Response(
                200,
                json={
                    "fields": {
                        k: {("date" if k == "@timestamp" else "keyword"): {"searchable": True}}
                        for k in fields
                    }
                },
            )
        assert (
            "process" in str(request.content)
            if len(requests) == 2
            else "file" in str(request.content)
        )
        return httpx.Response(
            200,
            json={
                "_shards": {"failed": 0},
                "timed_out": False,
                "hits": {"total": {"value": int(len(requests) == 2), "relation": "eq"}},
            },
        )

    monkeypatch.setattr(httpx.HTTPTransport, "handle_request", send)
    reply = ReportProvider(env_overrides=CONFIG).execute(
        ProposedQuery("H-1234", "elastic", SEQ, 1, 10)
    )
    assert reply.coverage == "no data" and "step 2" in reply.detail and len(requests) == 3


def test_event_filters_honor_case_insensitive_operator_and_spaced_negation():
    from hecate_runner.report_backtest import event_filters

    [probe] = event_filters('any where event.action IN~ ("start", "exec")')
    assert probe[0] == {
        "bool": {
            "should": [
                {"term": {"event.action": {"value": "start", "case_insensitive": True}}},
                {"term": {"event.action": {"value": "exec", "case_insensitive": True}}},
            ],
            "minimum_should_match": 1,
        }
    }
    probes = event_filters(
        'sequence by host.id [process where process.name == "a"] ! [file where file.name == "b"]'
    )
    assert probes == [({"term": {"event.category": "process"}},)]


def test_sequence_deduplicates_identical_event_kind_probes(monkeypatch):
    from hecate_runner.query_execution import ProposedQuery
    from hecate_runner.report_backtest import ReportProvider
    from tests.test_elastic_backtest import CONFIG

    query = (
        'sequence by host.id [process where process.name == "a"] '
        '[process where process.name == "b"]'
    )
    requests = []

    def send(self, request):
        requests.append(request.url.path)
        if request.url.path.endswith("_field_caps"):
            fields = request.url.params["fields"].split(",")
            return httpx.Response(
                200,
                json={
                    "fields": {
                        k: {("date" if k == "@timestamp" else "keyword"): {"searchable": True}}
                        for k in fields
                    }
                },
            )
        if request.url.path.endswith("_search"):
            return httpx.Response(
                200,
                json={
                    "_shards": {"failed": 0},
                    "timed_out": False,
                    "hits": {"total": {"value": 1, "relation": "eq"}},
                },
            )
        return httpx.Response(
            200, json={"is_partial": False, "is_running": False, "hits": {"sequences": []}}
        )

    monkeypatch.setattr(httpx.HTTPTransport, "handle_request", send)
    reply = ReportProvider(env_overrides=CONFIG).execute(
        ProposedQuery("H-1234", "elastic", query, 1, 10)
    )
    assert reply.ok
    assert sum(p.endswith("/_search") for p in requests) == 1


@pytest.mark.parametrize(
    "case", ["missing", "no data", "no matches", "matches", "too noisy", "partial", "error"]
)
def test_report_outcomes_with_localhost_remote_and_excluded_indexes(approved, monkeypatch, case):
    monkeypatch.setenv("ELASTIC_URL", "http://localhost:9200")
    monkeypatch.setenv("ELASTIC_INDEX", "east:logs-*,-east:logs-test-*")
    calls = fake(monkeypatch, case)
    run = invoke("--days", "1", "--max-daily-hits", "1" if case == "too noisy" else "20")
    expected = {"missing": "cannot run", "partial": "incomplete"}.get(case, case)
    assert f"H-0001 | {expected}" in run.output
    assert calls and all(r.url.path.startswith("/east:logs-*,-east:logs-test-*/") for r, _ in calls)
    [file] = (approved / ".hecate" / "report-backtests").glob("*.json")
    assert json.loads(file.read_text())["results"][0]["status"] == expected


@pytest.mark.parametrize(
    ("days", "threshold", "expected"),
    [
        (2, 3, "too noisy"),
        (2, 3.5, "incomplete"),
        (2, 4, "incomplete"),
        (3, 2.33, "too noisy"),  # Seven over three days exceeds the rounded rate.
    ],
)
def test_capped_report_uses_matches_already_found(approved, monkeypatch, days, threshold, expected):
    fake(monkeypatch, "cap")
    run = invoke("--days", str(days), "--max-results", "7", "--max-daily-hits", str(threshold))
    assert f"H-0001 | {expected} | matches>=7" in run.output
    [file] = (approved / ".hecate" / "report-backtests").glob("*.json")
    [result] = json.loads(file.read_text())["results"]
    assert result["status"] == expected
    assert result["matches"] == 7 and result["lower_bound"] is True
    if expected == "too noisy":
        assert "may be higher" in result["detail"] and result["detail"] in run.output
