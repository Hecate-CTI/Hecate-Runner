"""Report packs use real draft, lab-record and approval writers with synthetic inputs."""

import json
from pathlib import Path

import pytest
from hecate_agent.core import data_rules
from hecate_agent.core.report_events import write_events
from typer.testing import CliRunner

from hecate_runner.cli import app
from hecate_runner.report_drafts import (
    EVENTS_FILE,
    QUERY_FILE,
    SIGMA_FILE,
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
    import hashlib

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
