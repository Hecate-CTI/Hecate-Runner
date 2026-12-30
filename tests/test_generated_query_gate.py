"""A native query with no Sigma rule may be approved or deployed only on its own recorded checks."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest

from hecate_runner.deploy_safety import live_deploy_blockers
from hecate_runner.generated_queries import RECORD, generated_query_blockers
from hecate_runner.lifecycle import set_hunt_lifecycle
from hecate_runner.slack_bot import review_hunt
from tests.test_deploy_safety import _write_hunt

HUNT = "H-0200"
QUERY = 'process where process.name : "loader.exe"'


@pytest.fixture
def ws(tmp_path: Path) -> Path:
    workspace = tmp_path / "ws"
    _write_hunt(workspace)
    for path in (workspace / "queries" / HUNT).iterdir():
        path.unlink()
    (workspace / "queries" / HUNT / "one.eql").write_text(QUERY + "\n")
    return workspace


def record(ws: Path, **changes: object) -> None:
    entry = {
        "sha256": hashlib.sha256((QUERY + "\n").encode()).hexdigest(),
        "title": "Loader starts",
        "quote": "the loader ran",
        "parses": True,
        "unknown_fields": [],
        "quote_in_report": True,
        "lab": None,
    } | changes
    path = ws / "queries" / HUNT / RECORD
    path.write_text(json.dumps({"schema": "hecate-generated/1", "queries": {"one.eql": entry}}))


def test_a_query_with_no_sigma_and_no_record_is_blocked(ws: Path) -> None:
    assert any("one.eql" in reason for reason in live_deploy_blockers(ws, HUNT))


def test_a_query_that_passed_its_checks_is_not_blocked(ws: Path) -> None:
    record(ws)
    assert live_deploy_blockers(ws, HUNT) == []


@pytest.mark.parametrize(
    ("changes", "word"),
    [
        ({"parses": False}, "parse"),
        ({"parses": None}, "lab"),
        ({"parses": None, "lab": "failed"}, "lab"),
        ({"parses": True, "lab": "failed"}, "lab"),
        ({"unknown_fields": ["acme.thing"]}, "acme.thing"),
        ({"unknown_fields": None}, "fields"),
        ({"quote_in_report": False}, "quote"),
        ({"quote_in_report": "yes"}, "quote"),
        ({"sha256": "0" * 64}, "changed"),
    ],
)
def test_each_failed_or_missing_check_is_blocked(
    ws: Path, changes: dict[str, object], word: str
) -> None:
    record(ws, **changes)
    reasons = generated_query_blockers(ws, HUNT)
    assert len(reasons) == 1
    assert word in reasons[0]


def test_a_lab_run_settles_a_query_the_parser_cannot_read(ws: Path) -> None:
    record(ws, parses=None, lab="passed")
    assert generated_query_blockers(ws, HUNT) == []


@pytest.mark.parametrize("text", ["", "[]", '{"queries": []}', '{"queries": {"one.eql": 1}}'])
def test_a_damaged_record_is_blocked(ws: Path, text: str) -> None:
    (ws / "queries" / HUNT / RECORD).write_text(text)
    assert generated_query_blockers(ws, HUNT)


def test_an_edited_query_is_blocked(ws: Path) -> None:
    record(ws)
    (ws / "queries" / HUNT / "one.eql").write_text("process where true\n")
    assert "changed" in generated_query_blockers(ws, HUNT)[0]


def test_a_query_beside_its_sigma_rule_is_left_to_the_existing_checks(ws: Path) -> None:
    (ws / "queries" / HUNT / "one.yml").write_text("title: Loader\n")
    assert generated_query_blockers(ws, HUNT) == []


def test_adding_a_sigma_file_does_not_excuse_a_generated_query(ws: Path) -> None:
    record(ws, parses=False)
    (ws / "queries" / HUNT / "one.yml").write_text("title: Loader\n")
    assert generated_query_blockers(ws, HUNT)


def _planning(ws: Path) -> Path:
    path = next((ws / "hunts").rglob(f"{HUNT}.md"))
    path.write_text(
        path.read_text()
        .replace("status: testing", "status: planning")
        .replace("review_decision: approved\n", "")
    )
    return path


def test_an_unchecked_query_cannot_be_approved_even_with_an_override(ws: Path) -> None:
    record(ws, parses=None)
    path = _planning(ws)
    before = path.read_text()
    slack = review_hunt(ws, HUNT, approve=True, reviewer="ana", override="I accept this risk today")
    cli = set_hunt_lifecycle(ws, HUNT, "active", reason="because", actor="ana", force=True)
    assert not slack["ok"] and "lab" in slack["error"]
    assert not cli["ok"] and "lab" in cli["error"]
    assert path.read_text() == before


def test_an_unchecked_query_can_still_be_rejected(ws: Path) -> None:
    record(ws, parses=None)
    _planning(ws)
    assert review_hunt(ws, HUNT, approve=False, reviewer="ana", reason="noise")["ok"]
