"""Alert proof must come from Splunk and identify this exact execution."""

from datetime import UTC, datetime, timedelta
from unittest.mock import Mock

import pytest

from hecate_runner.bas.alerts import find_fired_alert


@pytest.fixture
def alert_case():
    start = datetime.now(UTC) - timedelta(seconds=60)
    event = {
        "hecate_bas_run_id": "this-run",
        "hecate_hunt_id": "H-TEST",
        "timestamp_utc": start.isoformat(),
    }
    record = {
        "savedsearch_name": "exact-rule",
        "sid": "scheduler-real",
        "trigger_time": (start + timedelta(seconds=20)).timestamp(),
    }
    client = Mock()
    client._request.side_effect = lambda method, endpoint, params: (
        {"entry": [{"name": "exact-rule", "content": {"search": "search Image=whoami"}}]}
        if "/saved/searches/" in endpoint
        else {"entry": [{"content": record}]}
    )
    client.get_search_results.return_value = [event]
    args = dict(
        name="exact-rule",
        query="Image=whoami",
        owner="nobody",
        app="search",
        run_id="this-run",
        hunt_id="H-TEST",
        started=start,
        ended=start + timedelta(seconds=2),
        excluded_sid="adhoc",
    )
    return client, record, event, args


def test_fired_alert_requires_its_own_results_and_reports_server_latency(alert_case):
    client, _record, _event, args = alert_case
    proof = find_fired_alert(client, **args)
    assert proof.sid == "scheduler-real"
    assert proof.name == "exact-rule"
    assert proof.latency_sec == 20
    client.get_search_results.assert_called_once_with("scheduler-real", count=100)
    assert client._request.call_args.args[1].endswith("/alerts/fired_alerts/exact-rule")


@pytest.mark.parametrize(
    "field,value",
    [
        ("savedsearch_name", "other-rule"),
        ("sid", "adhoc"),
        ("sid", ""),
        ("trigger_time", 0),
        ("trigger_time", "garbage"),
        ("trigger_time", float("nan")),
        ("trigger_time", float("inf")),
        ("trigger_time", 999999999999),
    ],
)
def test_alert_like_records_are_not_sufficient(alert_case, field, value):
    client, _record, _event, args = alert_case
    _record[field] = value
    assert find_fired_alert(client, **args) is None


@pytest.mark.parametrize(
    "field,value",
    [
        ("hecate_bas_run_id", "previous-run"),
        ("hecate_bas_run_id", None),
        ("hecate_hunt_id", "H-OTHER"),
        ("timestamp_utc", "1970-01-01T00:00:00Z"),
        ("timestamp_utc", None),
        ("timestamp_utc", float("nan")),
    ],
)
def test_alert_must_include_this_runs_time_scoped_event(alert_case, field, value):
    client, _record, _event, args = alert_case
    _event[field] = value
    assert find_fired_alert(client, **args) is None


def test_changed_saved_search_cannot_verify_original_hunt_rule(alert_case):
    client, _record, _event, args = alert_case
    args["query"] = "Image=other"
    assert find_fired_alert(client, **args) is None
    client.get_search_results.assert_not_called()


def test_alert_api_permission_error_is_not_a_detection_miss(alert_case):
    client, _record, _event, args = alert_case
    client._request.side_effect = PermissionError("403 fired alerts not readable")
    with pytest.raises(PermissionError):
        find_fired_alert(client, **args)


def test_alert_proof_extracted_from_utctime_field(alert_case):
    client, _record, _event, args = alert_case
    del _event["timestamp_utc"]
    _event["UtcTime"] = args["started"].isoformat()
    proof = find_fired_alert(client, **args)
    assert proof is not None
    assert proof.sid == "scheduler-real"


def test_alert_proof_fallback_when_primary_timestamp_is_corrupted(alert_case):
    client, _record, _event, args = alert_case
    _event["timestamp_utc"] = "CORRUPTED_TIMESTAMP"
    _event["UtcTime"] = args["started"].isoformat()
    proof = find_fired_alert(client, **args)
    assert proof is not None
    assert proof.sid == "scheduler-real"


def test_alert_proof_extracted_from_event_time_field(alert_case):
    client, _record, _event, args = alert_case
    del _event["timestamp_utc"]
    _event["event_time"] = args["started"].isoformat()
    proof = find_fired_alert(client, **args)
    assert proof is not None
    assert proof.sid == "scheduler-real"


def test_alert_proof_allows_backward_clock_skew(alert_case):
    client, _record, _event, args = alert_case
    _record["trigger_time"] = args["started"].timestamp() - 1.5
    proof = find_fired_alert(client, **args)
    assert proof is not None
    assert proof.sid == "scheduler-real"
    assert proof.latency_sec == 0.0


@pytest.fixture
def elastic_alert_case():
    import httpx

    from hecate_runner.bas.alerts import find_elastic_fired_alert

    start = datetime.now(UTC) - timedelta(seconds=60)
    rule_id = "hecate-h-test-whoami-abcd1234"
    eql_query = 'process where process.name == "whoami"'
    signal_source = {
        "kibana": {
            "alert": {
                "rule": {"rule_id": rule_id},
                "uuid": "sig-uuid-1",
                "start": (start + timedelta(seconds=15)).isoformat(),
                "original_event": {
                    "hecate_bas_run_id": "run-elastic",
                    "hecate_hunt_id": "H-TEST",
                    "@timestamp": start.isoformat(),
                },
            }
        }
    }

    def build_client(rule_payload=None, sig_payload=None, rule_status=200):
        client = Mock()
        client.get.return_value = httpx.Response(
            rule_status,
            json=rule_payload
            if rule_payload is not None
            else {"rule_id": rule_id, "name": "[H-TEST] Whoami", "query": eql_query},
            request=httpx.Request("GET", "https://kibana.example:5601/api/detection_engine/rules"),
        )
        client.post.return_value = httpx.Response(
            200,
            json=sig_payload
            if sig_payload is not None
            else {"hits": {"hits": [{"_id": "alert-doc-1", "_source": signal_source}]}},
            request=httpx.Request(
                "POST", "https://kibana.example:5601/api/detection_engine/signals/search"
            ),
        )
        return client

    args = dict(
        kibana_url="https://kibana.example:5601",
        api_key="-".join(["elastic", "fixture"]),
        rule_id=rule_id,
        query=eql_query,
        run_id="run-elastic",
        hunt_id="H-TEST",
        started=start,
        ended=start + timedelta(seconds=2),
    )
    return find_elastic_fired_alert, build_client, signal_source, args


def test_elastic_fired_alert_requires_rule_query_and_correlated_signal(elastic_alert_case):
    find_fn, build_client, _signal, args = elastic_alert_case
    client = build_client()
    proof = find_fn(client, **args)
    assert proof is not None
    assert proof.sid == "alert-doc-1"
    assert proof.name == "[H-TEST] Whoami"
    assert proof.latency_sec == pytest.approx(15.0, abs=0.01)


def test_elastic_fired_alert_rejects_drifted_rule_and_missing_run_marker(elastic_alert_case):
    find_fn, build_client, signal, args = elastic_alert_case

    # Missing remote rule -> None
    assert find_fn(build_client(rule_status=404), **args) is None

    # Drifted remote query -> None without querying signals
    drifted_client = build_client(
        rule_payload={"rule_id": args["rule_id"], "query": 'process where process.name == "id"'}
    )
    assert find_fn(drifted_client, **args) is None
    drifted_client.post.assert_not_called()

    # Wrong run_id in signal -> None
    signal["kibana"]["alert"]["original_event"]["hecate_bas_run_id"] = "other-run"
    assert find_fn(build_client(), **args) is None


def test_elastic_fired_alert_propagates_permission_error(elastic_alert_case):
    import httpx

    find_fn, build_client, _signal, args = elastic_alert_case
    client = build_client(rule_status=403)
    with pytest.raises(httpx.HTTPStatusError):
        find_fn(client, **args)


def test_elastic_fired_alert_handles_flat_dotted_kibana_signal_keys(elastic_alert_case):
    find_fn, build_client, _signal, args = elastic_alert_case
    start = args["started"]
    flat_source = {
        "kibana.alert.rule.rule_id": args["rule_id"],
        "kibana.alert.uuid": "flat-uuid-42",
        "kibana.alert.start": (start + timedelta(seconds=70)).isoformat(),
        "kibana.alert.original_time": start.isoformat(),
        "@timestamp": (start + timedelta(seconds=70)).isoformat(),
        "hecate_bas_run_id": args["run_id"],
        "hecate_hunt_id": args["hunt_id"],
    }
    client = build_client(
        sig_payload={"hits": {"hits": [{"_id": "flat-doc-1", "_source": flat_source}]}}
    )
    proof = find_fn(client, **args)
    assert proof is not None
    assert proof.sid == "flat-doc-1"
    assert proof.latency_sec == pytest.approx(70.0, abs=0.05)


def test_elastic_rejects_stale_original_even_with_fresh_alert_timestamp(elastic_alert_case):
    find_fn, build_client, signal, args = elastic_alert_case
    signal["@timestamp"] = args["started"].isoformat()
    signal["kibana"]["alert"]["original_event"]["@timestamp"] = (
        args["started"] - timedelta(days=1)
    ).isoformat()
    assert find_fn(build_client(), **args) is None


def test_elastic_searches_beyond_first_page_for_correlated_alert(elastic_alert_case):
    import httpx

    find_fn, build_client, signal, args = elastic_alert_case
    client = build_client()
    request = httpx.Request("POST", "https://kibana.example/signals")
    client.post.side_effect = [
        httpx.Response(
            200,
            json={"hits": {"hits": [{"_id": str(i), "_source": {}} for i in range(100)]}},
            request=request,
        ),
        httpx.Response(
            200, json={"hits": {"hits": [{"_id": "matching", "_source": signal}]}}, request=request
        ),
    ]
    assert find_fn(client, **args).sid == "matching"
    assert client.post.call_args_list[1].kwargs["json"]["from"] == 100
    assert "range" in client.post.call_args_list[0].kwargs["json"]["query"]["bool"]["filter"][1]


def test_elastic_fired_alert_rejects_missing_hits(elastic_alert_case):
    find_fn, build_client, _signal, args = elastic_alert_case
    with pytest.raises(ValueError, match="malformed hits"):
        find_fn(build_client(sig_payload={"hits": {}}), **args)
