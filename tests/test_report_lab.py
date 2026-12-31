"""Lab runs of report hunts. Docker is replaced here; the last test uses the real lab if asked."""

from __future__ import annotations

import json
import os
from contextlib import nullcontext
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from hecate_runner import report_lab
from hecate_runner.cli import app
from hecate_runner.commands import report_hunts as command
from hecate_runner.generated_queries import RECORD, generated_query_blockers
from hecate_runner.report_drafts import save_hunts
from hecate_runner.slack_bot import review_hunt


@pytest.fixture
def saved(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """Two saved hunts, as in production where no parser is installed."""
    for name in ("hunts", "queries", "research"):
        (tmp_path / name).mkdir()
    monkeypatch.setenv("HECATE_WORKSPACE", str(tmp_path))
    monkeypatch.setenv("PYTHON_DOTENV_DISABLED", "1")
    checks = {"parses": None, "parse_error": None, "unknown_fields": [], "quote_in_report": True}
    hunts = [
        {"title": name, "quote": "It ran.", "query": f'process where process.name : "{name}"'}
        | checks
        for name in ("one.exe", "two.exe")
    ]
    found = {
        "hunts": hunts,
        "rejected": [],
        "not_covered": [],
        "context": [],
        "report_sha256": "0" * 64,
        "prompt_sha256": "1" * 64,
        "model": "made-up",
    }
    job = {"label": "public", "generated": "cloud", "models": {"made-up": "cloud"}, "cost_usd": 0}
    save_hunts(tmp_path, found, job)
    return tmp_path


def lab(monkeypatch: pytest.MonkeyPatch, answer: Any) -> list[dict[str, str]]:
    seen: list[dict[str, str]] = []

    def fake(queries: dict[str, str]) -> dict[str, str]:
        seen.append(dict(queries))
        return answer(queries)

    monkeypatch.setattr(command, "run_queries", fake)
    return seen


def check(*ids: str) -> Any:
    return CliRunner().invoke(app, ["lab-check", *ids])


def hunt_file(workspace: Path, hunt_id: str) -> str:
    return next((workspace / "hunts").rglob(f"{hunt_id}.md")).read_text()


def test_a_pass_unblocks_the_hunt_and_shows_in_the_draft(
    saved: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    assert generated_query_blockers(saved, "H-0001")
    seen = lab(monkeypatch, lambda queries: dict.fromkeys(queries, ""))
    result = check()
    assert result.exit_code == 0, result.output
    assert set(seen[0]) == {"H-0001", "H-0002"}
    assert seen[0]["H-0001"] == (saved / "queries/H-0001/hunt.eql").read_text()
    assert generated_query_blockers(saved, "H-0001") == []
    assert "runs it in the lab" in hunt_file(saved, "H-0001")
    assert "needs a lab run" not in hunt_file(saved, "H-0001")
    assert review_hunt(saved, "H-0001", approve=True, reviewer="ana")["ok"]
    assert "No hunt is waiting" in check().output


def test_a_refused_query_is_recorded_and_cannot_be_approved(
    saved: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    lab(monkeypatch, lambda queries: dict.fromkeys(queries, "Unknown function [x]"))
    result = check("H-0001")
    assert result.exit_code == 1
    assert "Unknown function" in result.output
    assert "did not pass its lab run" in " ".join(generated_query_blockers(saved, "H-0001"))
    assert "failed its lab run" in hunt_file(saved, "H-0001")
    assert not review_hunt(saved, "H-0001", approve=True, reviewer="ana")["ok"]


def test_a_broken_lab_records_nothing(saved: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    def broken(queries: dict[str, str]) -> dict[str, str]:
        raise RuntimeError("Docker start failed")

    before = (saved / "queries/H-0001" / RECORD).read_bytes()
    lab(monkeypatch, broken)
    assert check("H-0001").exit_code == 1
    assert (saved / "queries/H-0001" / RECORD).read_bytes() == before


def test_a_query_that_changed_is_never_passed(saved: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    query = saved / "queries/H-0001/hunt.eql"
    lab(monkeypatch, lambda queries: (query.write_text("any where true\n"), {"H-0001": ""})[1])
    result = check("H-0001")  # changed while the lab ran
    assert result.exit_code == 1
    assert "not recorded" in result.output
    assert generated_query_blockers(saved, "H-0001")
    assert check("H-0001").exit_code == 2  # changed before it


def test_only_hunts_awaiting_review_run(saved: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    seen = lab(monkeypatch, lambda queries: dict.fromkeys(queries, ""))
    assert review_hunt(saved, "H-0001", approve=False, reviewer="ana", reason="no")["ok"]
    assert check("H-0001").exit_code == 2
    assert check("H-9999").exit_code == 2
    assert check().exit_code == 0
    assert [set(queries) for queries in seen] == [{"H-0002"}]


@pytest.mark.parametrize(
    ("name", "kind"),
    [
        ("@timestamp", "date"),
        ("destination.ip", "ip"),
        ("destination.port", "long"),
        ("http.response.status_code", "long"),
        ("process.parent.pid", "long"),
        ("file.code_signature.signed", "boolean"),
        ("process.code_signature.exists", "boolean"),
        ("process.code_signature.trusted", "boolean"),
        ("winlog.event_data.IpAddress", "keyword"),
        ("process.name", "keyword"),
        ("o365.audit.ExternalAccess", "boolean"),
        ("azure.signinlogs.properties.is_interactive", "boolean"),
        ("azure.signinlogs.properties.device_detail.is_managed", "boolean"),
        ("azure.signinlogs.properties.status.error_code", "long"),
        ("o365.audit.ParticipantInfo.HasForeignTenantUsers", "boolean"),
        ("azure.signinlogs.properties.device_detail.is_compliant", "boolean"),
        ("azure.signinlogs.caller_ip_address", "ip"),
        ("azure.graphactivitylogs.properties.client_auth_method", "long"),
        ("azure.graphactivitylogs.properties.token_issued_at", "date"),
    ],
)
def test_field_types_follow_the_common_schema(name: str, kind: str) -> None:
    assert report_lab.field_type(name) == kind


@pytest.mark.parametrize(
    ("body", "status", "expected"),
    [
        ({"is_partial": False, "is_running": False, "timed_out": False}, 200, ""),
        (
            {"error": {"root_cause": [{"reason": "line 1:5: bad\nquery"}]}},
            400,
            "line 1:5: bad query",
        ),
        ({"is_partial": True, "is_running": False}, 200, None),
        ({"error": {"reason": "busy"}}, 503, None),
    ],
)
def test_only_a_refusal_counts_as_a_failed_query(
    monkeypatch: pytest.MonkeyPatch, body: dict[str, Any], status: int, expected: str | None
) -> None:
    monkeypatch.setattr(report_lab, "_docker", lambda *a, **k: f"{json.dumps(body)}\n{status}")
    monkeypatch.setattr(report_lab, "RETRY_AFTER", 0)
    if expected is None:
        with pytest.raises(RuntimeError):
            report_lab._search("lab", "any where true")
    else:
        assert report_lab._search("lab", "any where true") == (expected, 0)


def test_one_hiccup_is_tried_again_and_two_are_an_error_that_says_why(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    fine = json.dumps({"is_partial": False, "is_running": False, "timed_out": False}) + "\n200"
    broken = json.dumps({"error": {"reason": "too busy"}}) + "\n500"
    replies = [broken, fine, broken, broken]
    monkeypatch.setattr(report_lab, "_docker", lambda *a, **k: replies.pop(0))
    monkeypatch.setattr(report_lab, "RETRY_AFTER", 0)
    assert report_lab._search("lab", "any where true") == ("", 0)
    with pytest.raises(RuntimeError, match="too busy"):
        report_lab._search("lab", "any where true")
    assert replies == []


def test_a_lab_that_cannot_load_its_event_is_an_error(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(report_lab, "_node", lambda: nullcontext("lab"))
    monkeypatch.setattr(report_lab, "_create_index", lambda *a: None)
    monkeypatch.setattr(report_lab, "_request", lambda *a: {"errors": True})
    with pytest.raises(RuntimeError):
        report_lab.run_queries({"H-0001": "any where true"})


@pytest.mark.skipif(
    not os.environ.get("HECATE_TEST_LAB"), reason="needs Docker; set HECATE_TEST_LAB=1"
)
def test_the_real_lab_tells_good_queries_from_bad_ones() -> None:
    queries = {
        "plain": 'file where event.type == "creation" and file.path : "/etc/cron.d/*"',
        "runs": 'sequence by source.ip with maxspan=5m [any where event.action == "x"] with runs=10',
        "range": 'network where not cidrMatch(destination.ip, "10.0.0.0/8") and destination.port >= 1000',
        "syntax": "process where and or",
        "field": 'any where acme.thing == "x"',
        "type": 'any where destination.port : "x*"',
    }
    results = report_lab.run_queries(queries)
    assert {name for name, error in results.items() if not error} == {"plain", "runs", "range"}


def scenario(match: str, near: str, other: str) -> dict[str, Any]:
    def one(name: str) -> list[dict[str, Any]]:
        fields = {"event.category": "process", "host.id": "a", "process.name": name}
        return [{"after_seconds": 0, "fields": fields}]

    return {
        "match": one(match),
        "near_misses": [{"what": "near", "events": one(near)}],
        "lookalike": {"what": "other", "events": one(other)},
        "problems": [],
    }


@pytest.mark.skipif(
    not os.environ.get("HECATE_TEST_LAB"), reason="needs Docker; set HECATE_TEST_LAB=1"
)
def test_the_real_lab_runs_microsoft_cloud_hunts() -> None:
    def one(**changed: Any) -> list[dict[str, Any]]:
        fields = {
            "event.category": "authentication",
            "event.dataset": "azure.signinlogs",
            "user.name": "ana@example.com",
            "azure.signinlogs.properties.status.error_code": 0,
            "azure.signinlogs.properties.is_interactive": True,
        }
        return [{"after_seconds": 0, "fields": fields | changed}]

    failed = {"azure.signinlogs.properties.status.error_code": 50126}
    background = {"azure.signinlogs.properties.is_interactive": False}
    events = {
        "match": one(),
        "near_misses": [{"what": "wrong password", "events": one(**failed)}],
        "lookalike": {"what": "background sign-in", "events": one(**background)},
        "problems": [],
    }
    query = (
        'any where event.dataset == "azure.signinlogs" '
        "and azure.signinlogs.properties.status.error_code == 0 "
        "and azure.signinlogs.properties.is_interactive == true"
    )
    with report_lab.lab() as running:
        assert running.test(query, events) == report_lab.LabResult()


def test_repeated_events_are_written_out_at_their_own_times() -> None:
    often = {"after_seconds": 10, "fields": {"host.id": "a"}, "repeat": 3, "every_seconds": 0.5}
    rows = report_lab.rows("1/match", [often, {"after_seconds": 0, "fields": {"host.id": "b"}}])
    assert len(rows) == 4
    times = [row["@timestamp"][17:21] for row in rows.values() if row["host.id"] == "a"]
    assert times == ["10+0", "10.5", "11+0"]
    assert {row[report_lab.SCENARIO] for row in rows.values()} == {"1/match"}


def test_the_result_names_what_was_missed_and_what_wrongly_matched() -> None:
    hits = {"match": 0, "near miss 1": 2, "lookalike": 0}
    names = {"near miss 1": "not a document", "lookalike": "autosave"}
    result = report_lab.judge(hits, names)
    assert (result.missed, result.also_matches) == (True, ("near miss 1: not a document",))
    clean = report_lab.judge({"match": 1, "near miss 1": 0, "lookalike": 0}, names)
    assert clean == report_lab.LabResult()


@pytest.mark.skipif(
    not os.environ.get("HECATE_TEST_LAB"), reason="needs Docker; set HECATE_TEST_LAB=1"
)
def test_the_real_lab_finds_the_activity_and_keeps_scenarios_apart() -> None:
    query = 'process where process.name == "bad.exe"'
    pair = (
        'sequence by host.id with maxspan=1m [process where process.name == "bad.exe"] '
        '[process where process.name == "good.exe"]'
    )
    with report_lab.lab() as running:
        right = running.test(query, scenario("bad.exe", "good.exe", "other.exe"))
        blind = running.test(query, scenario("good.exe", "bad.exe", "other.exe"))
        # Its two halves exist only in different scenarios, so nothing may match.
        apart = running.test(pair, scenario("bad.exe", "good.exe", "other.exe"))
        counted = (
            "sequence by host.id with maxspan=5s "
            + '[process where process.name == "bad.exe"] with runs=100'
        )
        burst = scenario("bad.exe", "good.exe", "other.exe")
        burst["match"][0] |= {"repeat": 300, "every_seconds": 0.01}
        many = running.test(counted, burst)
        address = 'network where source.ip in ("10.0.0.1")'
        refused = running.test(address, scenario("bad.exe", "good.exe", "other.exe"))
    assert right == report_lab.LabResult()
    assert (blind.missed, blind.also_matches) == (True, ("near miss 1: near",))
    assert (apart.missed, apart.also_matches) == (True, ())
    assert many == report_lab.LabResult()
    assert "must be [ip]" in refused.error


def test_inventory_mapping_handles_multifields_aliases_and_custom_types() -> None:
    from hecate_agent.core.field_inventory import (
        FIELD_INVENTORY_SCHEMA_VERSION,
        FieldEntry,
        FieldInventory,
    )

    inv = FieldInventory(
        schema_version=FIELD_INVENTORY_SCHEMA_VERSION,
        status="declared",
        draft=True,
        source_sha256="c" * 64,
        fields={
            "@timestamp": FieldEntry(type="date"),
            "winlog.event_id": FieldEntry(type="keyword"),
            "process.command_line": FieldEntry(type="text"),
            "process.command_line.keyword": FieldEntry(
                type="keyword", multi_field_of="process.command_line"
            ),
            "metric.ratio": FieldEntry(type="scaled_float"),
            "tag.const": FieldEntry(type="constant_keyword"),
            "host.alias_name": FieldEntry(type="alias", notes="alias for host.hostname"),
            "host.hostname": FieldEntry(type="keyword"),
            "raw.disabled": FieldEntry(
                type="object", searchable=False, indexed=False, enabled=False
            ),
        },
    )
    props, event = report_lab._inventory_mapping_and_event(inv)
    assert props["winlog.event_id"] == {"type": "keyword"}
    assert props["process.command_line"] == {
        "type": "text",
        "fields": {"keyword": {"type": "keyword"}},
    }
    assert "process.command_line.keyword" not in props
    assert "process.command_line.keyword" not in event
    assert props["host.alias_name"] == {"type": "alias", "path": "host.hostname"}
    assert "host.alias_name" not in event
    assert props["metric.ratio"] == {"type": "scaled_float", "scaling_factor": 100}
    assert event["metric.ratio"] == 0.0
    assert props["tag.const"] == {"type": "constant_keyword", "value": "hecate-lab"}
    assert "raw.disabled" not in props


def test_lab_check_forwards_inventory_and_formats_subcent_cost(
    saved: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from hecate_agent.core.field_inventory import (
        FIELD_INVENTORY_SCHEMA_VERSION,
        FieldEntry,
        FieldInventory,
    )

    from hecate_runner.report_drafts import format_cost

    assert format_cost(0.002) == "$0.0020"
    assert format_cost(0.04) == "$0.04"
    assert format_cost(0.0) == "$0.00"

    inv = FieldInventory(
        schema_version=FIELD_INVENTORY_SCHEMA_VERSION,
        status="declared",
        draft=True,
        source_sha256="d" * 64,
        fields={"winlog.event_id": FieldEntry(type="keyword")},
    )
    inv_path = saved / "inv.json"
    inv.write_json(inv_path)

    captured: list[FieldInventory | None] = []

    def fake(queries: dict[str, str], *, inventory: FieldInventory | None = None) -> dict[str, str]:
        captured.append(inventory)
        return dict.fromkeys(queries, "")

    monkeypatch.setattr(command, "run_queries", fake)
    result = CliRunner().invoke(app, ["lab-check", "H-0001", "--inventory", str(inv_path)])
    assert result.exit_code == 0, result.output
    assert captured == [inv]
    rec = json.loads((saved / "queries/H-0001" / RECORD).read_text())
    assert rec["queries"]["hunt.eql"]["lab_run"]["inventory_status"] == "declared"
    assert rec["queries"]["hunt.eql"]["lab_run"]["inventory_source_sha256"] == "d" * 64

    sym = saved / "sym.json"
    sym.symlink_to(inv_path)
    assert CliRunner().invoke(app, ["lab-check", "H-0002", "--inventory", str(sym)]).exit_code == 2
