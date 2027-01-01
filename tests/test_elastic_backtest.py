"""Offline tests. All HTTP responses are fakes."""

import json
import secrets
from datetime import datetime

import httpx
import pytest

from hecate_runner.backtest import backtest_hunt
from hecate_runner.query_execution import ProposedQuery

CONFIG = {
    "ELASTIC_URL": "https://search.invalid",
    "ELASTIC_INDEX": "demo-*",
    "ELASTIC_API_KEY": secrets.token_urlsafe(16),
}
SEQ = "sequence by host.id [process where true] [file where true]"


def fake_http(monkeypatch, data):
    sent = []

    def send(self, request):
        sent.append(request)
        return httpx.Response(200, json=data)

    monkeypatch.setattr(httpx.HTTPTransport, "handle_request", send)
    return sent


def test_sequence_is_one_match_and_each_entity_counts_once_per_match(tmp_path, monkeypatch):
    from hecate_runner.query_execution import ElasticQueryProvider

    query_dir = tmp_path / "queries" / "H-0131"
    query_dir.mkdir(parents=True)
    (query_dir / "hunt.eql").write_text(SEQ)

    def event(user):
        return {"_source": {"host": {"id": "h1"}, "user": {"name": user}}}

    sequences = [{"events": [event("a"), event("a")]}, {"events": [event("a"), event("b")]}]
    fake_http(
        monkeypatch, {"is_partial": False, "is_running": False, "hits": {"sequences": sequences}}
    )
    report = backtest_hunt(
        "H-0131", tmp_path, provider=ElasticQueryProvider(env_overrides=CONFIG), save=False
    )
    assert report.total_hits == 2
    rule = report.rules[0]
    assert [(x.value, x.count, x.share) for x in rule.top_hosts] == [("h1", 2, 1)]
    assert [(x.value, x.count, x.share) for x in rule.top_users] == [("a", 2, 1), ("b", 1, 0.5)]


def bounded():
    from hecate_runner.elastic_backtest import ElasticBacktestProvider

    return ElasticBacktestProvider(env_overrides=CONFIG, timeout_sec=15, max_limit=5)


def proposed():
    return ProposedQuery("H-0131", "backtest:elastic", SEQ, 2, 5)


def test_running_search_never_triggers_a_delete(monkeypatch):
    sent = fake_http(
        monkeypatch,
        {"id": "fake-job", "is_running": True, "is_partial": True, "hits": {"sequences": []}},
    )
    result = bounded().execute(proposed())
    assert not result.ok and result.coverage == "incomplete"
    assert [(r.method, r.url.path) for r in sent] == [("POST", "/demo-*/_eql/search")]
    body = json.loads(sent[0].content)
    assert "wait_for_completion_timeout" not in body
    assert body["size"] == 5
    span = body["filter"]["range"]["@timestamp"]
    assert (datetime.fromisoformat(span["lt"]) - datetime.fromisoformat(span["gte"])).days == 2
    assert sent[0].extensions["timeout"]["read"] == 15


@pytest.mark.parametrize(
    "route",
    [
        "_bulk",
        "_update",
        "_delete_by_query",
        "_doc",
        "_security/api_key",
        "_eql/search/id",
        "../_search",
        "_search?scroll=1",
        "_search/../_bulk",
    ],
)
def test_refuse_every_route_except_the_three_reads(monkeypatch, route):
    sent = fake_http(monkeypatch, {})
    with pytest.raises(ValueError):
        bounded()._post(route, {})
    assert not sent


@pytest.mark.parametrize(
    ("name", "value"),
    [
        ("ELASTIC_URL", "https://secret@search.invalid"),
        ("ELASTIC_URL", "http://remote.invalid"),
        ("ELASTIC_URL", "https://search.invalid/_bulk"),
        ("ELASTIC_INDEX", "../other"),
        ("ELASTIC_INDEX", "demo%2f_bulk"),
        ("ELASTIC_INDEX", "_security"),
        ("ELASTIC_URL", "http://localhost.invalid"),
        ("ELASTIC_INDEX", "east:_bulk"),
        ("ELASTIC_INDEX", "logs-*,-../_bulk"),
        ("ELASTIC_INDEX", "logs-*,-"),
        ("ELASTIC_INDEX", "east:.."),
        ("ELASTIC_INDEX", "east::logs"),
    ],
)
def test_refuse_unsafe_configuration_without_echoing_it(monkeypatch, name, value):
    sent = fake_http(monkeypatch, {})
    provider = bounded()
    provider.env_overrides = CONFIG | {name: value}
    result = provider.execute(proposed())
    assert not result.ok and not sent and value not in result.detail


@pytest.mark.parametrize(
    ("days", "size", "timeout"),
    [(0, 1, 10), (8, 1, 10), (1, 0, 10), (1, 6, 10), (1, 1, 0), (1, 1, 61)],
)
def test_hard_limits_before_io(monkeypatch, days, size, timeout):
    sent = fake_http(monkeypatch, {})
    q = proposed()
    q.time_range_days, q.limit = days, size
    provider = bounded()
    provider.timeout_sec = timeout
    assert not provider.execute(q).ok
    assert not sent


@pytest.mark.parametrize(
    "bad",
    [
        {"timed_out": True},
        {"shard_failures": [{}]},
        {"is_partial": True},
        {"hits": {"total": {"value": 1, "relation": "gte"}, "sequences": []}},
        {"hits": {"sequences": [{"events": []}]}},
        {},
    ],
)
def test_no_false_zero_on_unfinished_or_malformed_responses(monkeypatch, bad):
    fake_http(monkeypatch, bad)
    assert not bounded().execute(proposed()).ok


def test_sequence_names_and_local_accounts_are_scoped_per_host():
    from hecate_runner.backtest import _summarize_entities

    def event(host, user):
        return {
            "_source": {
                "host": {"id": host, "name": "desktop"},
                "user": {"id": "1000", "name": user},
            }
        }

    a, b = event("machine-a", "alice"), event("machine-b", "bob")
    hosts, users, _, _, suggestions = _summarize_entities([{"events": [a, a, b]}] * 3)
    assert [(h.value, h.count) for h in hosts] == [("desktop", 3), ("desktop", 3)]
    assert [(u.value, u.count) for u in users] == [("alice", 3), ("bob", 3)]
    assert all(s.field not in {"user.id", "host.id"} for s in suggestions)


def test_local_id_fallback_never_becomes_a_bare_exclusion():
    from hecate_runner.backtest import _summarize_entities

    rows = [{"host.name": name, "user.id": "1000"} for name in ("one", "two")] * 3
    _, users, _, _, suggestions = _summarize_entities(rows)
    assert len(users) == 2 and all(u.count == 3 for u in users)
    assert len({u.value for u in users}) == 2
    assert not any(s.dimension == "user" for s in suggestions)
    _, users, _, _, suggestions = _summarize_entities([{"user.id": "1000"}] * 4)
    assert not users and not suggestions


def test_name_from_later_sequence_step_replaces_id_without_recounting():
    from hecate_runner.backtest import _summarize_entities

    ids = {"host.id": "machine-a", "user.id": 0}
    named = ids | {"host.name": "desktop", "user.name": "root"}
    hosts, users, *_ = _summarize_entities([{"events": [ids, named]}])
    assert [(h.value, h.count) for h in hosts] == [("desktop", 1)]
    assert [(u.value, u.count) for u in users] == [("root", 1)]


def test_exclusion_field_belongs_to_the_named_entity():
    from hecate_runner.backtest import _summarize_entities

    rows = [{"user.name": "analyst", "user.id": "1000", "host.name": "one"}] * 4
    rows.append({"host.name": "two", "user.id": "1001"})
    *_, suggestions = _summarize_entities(rows)
    assert [(s.field, s.value) for s in suggestions if s.dimension == "user"] == [
        ("user.name", "analyst")
    ]


@pytest.mark.parametrize(
    ("status", "kind", "coverage", "detail"),
    [
        (400, "verification_exception", "missing_fields", "unmapped fields: host.id"),
        (404, "index_not_found_exception", "missing_source", "index was missing"),
    ],
)
def test_bounded_error_preserves_only_safe_diagnostics(monkeypatch, status, kind, coverage, detail):
    def send(self, request):
        reason = (
            "Unknown column [host.id], Unknown column [private.field] " + CONFIG["ELASTIC_API_KEY"]
        )
        return httpx.Response(status, json={"error": {"type": kind, "reason": reason}})

    monkeypatch.setattr(httpx.HTTPTransport, "handle_request", send)
    result = bounded().execute(proposed())
    assert not result.ok and result.coverage == coverage and detail in result.detail
    assert "private.field" not in result.detail and CONFIG["ELASTIC_API_KEY"] not in result.detail


@pytest.mark.parametrize(
    ("url", "index"),
    [
        ("http://localhost:9200", "logs-*"),
        ("https://search.invalid", "east:logs-*"),
        ("https://search.invalid", "logs-*,-logs-test-*"),
        ("https://search.invalid", "*:logs-*,-east:*"),
    ],
)
def test_supported_index_expressions_reach_only_eql(monkeypatch, url, index):
    sent = fake_http(
        monkeypatch, {"is_partial": False, "is_running": False, "hits": {"sequences": []}}
    )
    provider = bounded()
    provider.env_overrides = CONFIG | {"ELASTIC_URL": url, "ELASTIC_INDEX": index}
    assert provider.execute(proposed()).ok
    assert [str(r.url) for r in sent] == [f"{url}/{index}/_eql/search"]
