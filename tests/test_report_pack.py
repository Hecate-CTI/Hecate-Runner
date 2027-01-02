"""Report packs use real draft, lab-record and approval writers with synthetic inputs."""

import hashlib
import json
from pathlib import Path
from typing import Any

import pytest
from hecate_agent.core import data_rules
from hecate_agent.core.report_events import write_events
from typer.testing import CliRunner

from hecate_runner.cli import app
from hecate_runner.report_drafts import (
    EVENTS_FILE,
    QUERY_FILE,
    SIGMA_FILE,
    save_hunts,
    save_lab_result,
    saved_hunt,
)
from hecate_runner.slack_bot import review_hunt
from tests.test_hunt_trials import REPORT, Replies, scenarios

pytest_plugins = ("tests.test_hunt_trials",)


def approve(workspace: Path, hunt_id: str = "H-0001") -> None:
    result = review_hunt(
        workspace, hunt_id, approve=True, reviewer="Ana", override="Synthetic test fixture only."
    )
    assert result["ok"], result


def check(workspace: Path, *, tested: bool = True) -> None:
    query = (workspace / "queries/H-0001" / QUERY_FILE).read_text()
    scenario = None
    if tested:
        _, hunt = saved_hunt(workspace, "H-0001")
        with data_rules.job(data_rules.PUBLIC):
            [scenario] = write_events(REPORT, [hunt], Replies(scenarios(1)))
        assert not scenario["problems"]
    save_lab_result(
        workspace,
        "H-0001",
        query,
        "",
        events="tested" if tested else "no test events: missing controls",
        also_matches=("lookalike: updater",) if tested else (),
        scenario=scenario,
        sigma={"problem": "", "rule": "title: Synthetic", "conversions": {}} if tested else None,
    )


def invoke(workspace: Path, *ids: str):
    return CliRunner().invoke(app, ["report-pack", *ids, "--output", str(workspace / "pack.json")])


def test_export_approved_report_hunt(ws: Path) -> None:
    check(ws)
    approve(ws)
    result = invoke(ws, "H-0001")
    assert result.exit_code == 0, result.output
    folder = ws / "queries/H-0001"
    [hunt] = json.loads((ws / "pack.json").read_text())["hunts"]
    assert hunt["hunt_id"] == "H-0001"
    assert hunt["query"] == (folder / QUERY_FILE).read_text()
    assert hunt["quote"] == "one.exe ran."
    assert hunt["report_sha256"] == hashlib.sha256(REPORT.encode()).hexdigest()
    assert hunt["lab"] == "passed"
    assert hunt["lab_run"]["events"] == "tested"
    assert hunt["test_events"] == json.loads((folder / EVENTS_FILE).read_text())
    assert hunt["test_events"]["match"]
    assert hunt[SIGMA_FILE] == (folder / SIGMA_FILE).read_text()
    assert "lookalike: updater" in str(hunt["warnings"])
    assert "not run on other platforms" in str(hunt["warnings"])
    assert hunt["reviewed_by"] == "Ana"


def test_no_events_warning_and_no_overwrite(ws: Path) -> None:
    check(ws, tested=False)
    approve(ws)
    assert invoke(ws, "H-0001").exit_code == 0
    [hunt] = json.loads((ws / "pack.json").read_text())["hunts"]
    assert hunt["test_events"] is None and SIGMA_FILE not in hunt
    assert "missing controls" in str(hunt["warnings"])
    assert invoke(ws, "H-0001").exit_code != 0


@pytest.mark.parametrize(
    "problem",
    [
        "pending",
        "rejected",
        "changed",
        "failed",
        "missing",
        "events",
        "symlink",
        "quote",
        "digest",
        "unknown",
        "no_lab",
    ],
)
def test_pack_refuses_incomplete_or_unsafe_artifacts(ws: Path, problem: str) -> None:
    check(ws)
    folder = ws / "queries/H-0001"
    if problem == "rejected":
        assert review_hunt(ws, "H-0001", approve=False, reviewer="Ana")["ok"]
    elif problem != "pending":
        approve(ws)
        record = folder / "generated.json"
        data = json.loads(record.read_text())
        entry = data["queries"][QUERY_FILE]
        if problem == "changed":
            (folder / QUERY_FILE).write_text("different")
        elif problem == "failed":
            entry["lab"] = "failed"
        elif problem == "no_lab":
            entry.update(parses=True, lab=None)
        elif problem == "missing":
            del data["queries"][QUERY_FILE]
            (folder / "hunt.yml").touch()
        elif problem == "events":
            (folder / EVENTS_FILE).unlink()
        elif problem == "symlink":
            (folder / SIGMA_FILE).unlink()
            (folder / SIGMA_FILE).symlink_to(ws.parent / "report.txt")
        elif problem == "quote":
            entry["quote"] = " "
        elif problem == "digest":
            data["report_sha256"] = "unknown"
        elif problem == "unknown":
            entry["unknown_fields"] = ["unknown.field"]
        record.write_text(json.dumps(data))
    result = invoke(ws, "H-0001")
    assert result.exit_code == 2 and "H-0001" in result.output
    assert not (ws / "pack.json").exists()


def test_mixed_batch_writes_nothing(ws: Path) -> None:
    check(ws)
    approve(ws)
    result = invoke(ws, "H-0001", "H-0002")
    assert result.exit_code == 2 and "H-0002" in result.output
    assert not (ws / "pack.json").exists()


@pytest.mark.parametrize("invalid", [{"events": [{}]}, {"match": []}, {"match": "invalid"}])
def test_tested_hunt_requires_nonempty_match_list(ws: Path, invalid: dict) -> None:
    check(ws)
    approve(ws)
    (ws / "queries/H-0001" / EVENTS_FILE).write_text(json.dumps(invalid))
    result = invoke(ws, "H-0001")
    assert result.exit_code == 2 and "missing test events" in result.output
    assert not (ws / "pack.json").exists()


DIGEST = hashlib.sha256(REPORT.encode()).hexdigest()
GAPS = [
    {"behaviour": "Pasted <a string> into 1ty[.]me", "reason": "no `clipboard`\n## Rejected"},
    "Token theft",
]


def save(ws: Path, *titles: str, gaps: Any = (), rewrites: str = "") -> list[str]:
    """Another run of the same report, or a rewrite of one of its hunts."""
    checks = {"parses": None, "parse_error": None, "unknown_fields": [], "quote_in_report": True}
    hunts = [
        {
            "title": title,
            "quote": "one.exe ran.",
            "query": f'process where process.name : "{title}"',
        }
        | checks
        for title in titles
    ]
    found = {"hunts": hunts, "rejected": [], "not_covered": list(gaps), "context": []}
    found |= {"report_sha256": DIGEST, "prompt_sha256": "1" * 64, "model": "made-up"}
    if rewrites:
        found |= {"rewrites": rewrites, "note": "Narrower."}
    job = {"label": "public", "generated": "cloud", "models": {"made-up": "cloud"}, "cost_usd": 0}
    return save_hunts(ws, found, job, summarize=not rewrites)[0]


def passed(ws: Path, hunt_id: str) -> None:
    text = (ws / "queries" / hunt_id / QUERY_FILE).read_text()
    save_lab_result(ws, hunt_id, text, "", events="no test events: made up")
    approve(ws, hunt_id)


def reports(ws: Path) -> list[dict[str, Any]]:
    return json.loads((ws / "pack.json").read_text())["reports"]


def test_a_pack_lists_what_its_run_of_the_report_did_not_cover(ws: Path) -> None:
    three, four = save(ws, "three.exe", "four.exe", gaps=GAPS)
    passed(ws, three)
    assert review_hunt(ws, four, approve=False, reviewer="Ana")["ok"]
    result = invoke(ws, three)
    assert result.exit_code == 0, result.output
    assert "2 gaps" in result.output and "1 other hunt" in result.output
    [report] = reports(ws)
    assert report["report_sha256"] == DIGEST
    assert report["not_covered"] == [
        "Pasted <a string> into 1ty[.]me: no `clipboard` ## Rejected",
        "Token theft",
    ]
    # A hunt that was written but is not in the pack is not covered by it either.
    assert report["hunts_not_in_pack"] == [
        {"hunt_id": four, "title": "four.exe", "status": "suppressed"}
    ]


def test_a_rewritten_hunt_keeps_the_gaps_of_its_first_version(ws: Path) -> None:
    [three] = save(ws, "three.exe", gaps=GAPS)
    [new] = save(ws, "five.exe", rewrites=three)
    assert review_hunt(ws, three, approve=False, reviewer="Ana")["ok"]
    [newer] = save(ws, "six.exe", rewrites=new)
    assert review_hunt(ws, new, approve=False, reviewer="Ana")["ok"]
    passed(ws, newer)
    assert invoke(ws, newer).exit_code == 0
    [report] = reports(ws)
    assert len(report["not_covered"]) == 2
    assert report["hunts_not_in_pack"] == []  # both were replaced by the one in the pack


def test_two_runs_of_a_report_are_listed_apart_and_no_gaps_is_an_empty_list(ws: Path) -> None:
    [three] = save(ws, "three.exe", gaps=GAPS)
    passed(ws, "H-0001")
    passed(ws, three)
    assert invoke(ws, "H-0001", three).exit_code == 0
    first, second = reports(ws)
    assert first["not_covered"] == [] and len(second["not_covered"]) == 2
    assert [hunt["hunt_id"] for hunt in first["hunts_not_in_pack"]] == ["H-0002"]


@pytest.mark.parametrize("damage", ["missing", "no section", "another report"])
def test_a_pack_without_its_list_of_gaps_is_refused(ws: Path, damage: str) -> None:
    passed(ws, "H-0001")
    [summary] = (ws / "research").glob("report-*.md")
    if damage == "missing":
        summary.unlink()
    else:
        old, new = ("## Not covered", "## Notes") if damage == "no section" else (DIGEST, "f" * 64)
        summary.write_text(summary.read_text().replace(old, new))
    result = invoke(ws, "H-0001")
    assert result.exit_code == 2 and "list of gaps" in result.output
    assert not (ws / "pack.json").exists()


def test_a_pack_says_what_the_report_does_not_have(ws: Path) -> None:
    check(ws)
    path = ws / "queries/H-0001/generated.json"
    data = json.loads(path.read_text())
    evidence = {
        "quotes": ["one.exe ran."],
        "value_lines": ["Indicators: one.exe"],
        "added": "It runs as a program.",
        "not_in_report": ["two.exe"],
    }
    data["queries"][QUERY_FILE] |= evidence
    path.write_text(json.dumps(data))
    approve(ws)
    assert invoke(ws, "H-0001").exit_code == 0
    [hunt] = json.loads((ws / "pack.json").read_text())["hunts"]
    assert {key: hunt[key] for key in evidence} == evidence


def test_a_pack_refuses_a_rewrite_that_dropped_inventory_provenance(ws: Path) -> None:
    path = ws / "queries/H-0001/generated.json"
    old = json.loads(path.read_text())
    old |= {
        "inventory_status": "declared",
        "inventory_draft": True,
        "inventory_source_sha256": "a" * 64,
    }
    path.write_text(json.dumps(old))
    assert review_hunt(ws, "H-0001", approve=False, reviewer="Ana")["ok"]
    [new_id] = save(ws, "rewritten.exe", rewrites="H-0001")
    passed(ws, new_id)
    result = invoke(ws, new_id)
    assert result.exit_code == 2 and "inventory" in result.output.lower()
    assert not (ws / "pack.json").exists()

    # An explicit replacement inventory on the rewritten hunt stays allowed.
    new_path = ws / "queries" / new_id / "generated.json"
    new_data = json.loads(new_path.read_text())
    new_data |= {
        "inventory_status": "verified",
        "inventory_draft": False,
        "inventory_source_sha256": "b" * 64,
    }
    new_path.write_text(json.dumps(new_data))
    ok = invoke(ws, new_id)
    assert ok.exit_code == 0, ok.output
    [packed] = json.loads((ws / "pack.json").read_text())["hunts"]
    assert packed["generation"]["inventory_status"] == "verified"
    assert packed["generation"]["inventory_source_sha256"] == "b" * 64
