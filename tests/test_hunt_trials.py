"""test-hunts: test events, the lab and one repair. The lab and the model's replies are made up here."""

from __future__ import annotations

import contextvars
import hashlib
import json
from collections.abc import Callable
from contextlib import nullcontext
from pathlib import Path
from typing import Any

import pytest
from hecate_agent.core.llm_provider import LLMProvider, LLMResponse
from typer.testing import CliRunner

from hecate_runner.cli import app
from hecate_runner.commands import hunt_trials as command
from hecate_runner.generated_queries import RECORD, generated_query_blockers
from hecate_runner.report_drafts import EVENTS_FILE, SIGMA_FILE, save_hunts
from hecate_runner.report_lab import LabResult

REPORT = "one.exe ran.\nThen two.exe ran."
EVENT = {"after_seconds": 0, "fields": {"event.category": "process", "process.name": "one.exe"}}
WANTED = {
    "events": [EVENT],
    "near_misses": [{"event": 1, "field": "process.name", "value": "x.exe", "why": "another"}],
    "lookalike": {"what": "Updater", "events": [EVENT]},
}


def query(name: str) -> str:
    return f'process where process.name : "{name}"'


class Replies(LLMProvider):
    provider_name = "test"
    model = "made-up"

    def __init__(self, *replies: Any) -> None:
        self.replies, self.asked = list(replies), []

    def complete(self, messages: Any, max_tokens: int = 4096, temperature: float = 0.7) -> Any:
        self.asked.append(messages[-1]["content"])
        reply = self.replies.pop(0)
        if isinstance(reply, Exception):
            raise reply
        return LLMResponse(json.dumps(reply), 1, 1, self.model, 1, 0.0)


def scenarios(*numbers: int) -> dict[str, Any]:
    return {"scenarios": [WANTED | {"number": n} for n in numbers]}


def fixed(name: str) -> dict[str, Any]:
    hunt = {"number": 1, "title": name, "query": query(name), "quote": "one.exe ran."}
    return {"hunts": [hunt]}


@pytest.fixture
def ws(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    workspace = tmp_path / "ws"
    for name in ("hunts", "queries", "research"):
        (workspace / name).mkdir(parents=True)
    (tmp_path / "report.txt").write_text(REPORT)
    monkeypatch.setenv("HECATE_WORKSPACE", str(workspace))
    monkeypatch.setenv("HECATE_RUNNER_REPORT_HUNTS_ENABLED", "true")
    monkeypatch.setenv("PYTHON_DOTENV_DISABLED", "1")
    monkeypatch.setattr("hecate_agent.core.report_hunts._parse_eql", lambda text: (None, None))
    checks = {"parses": None, "parse_error": None, "unknown_fields": [], "quote_in_report": True}
    found = {
        "hunts": [
            {"title": name, "quote": "one.exe ran.", "query": query(name)} | checks
            for name in ("one.exe", "two.exe")
        ],
        "rejected": [],
        "not_covered": [],
        "context": [],
        "report_sha256": hashlib.sha256(REPORT.encode()).hexdigest(),
        "prompt_sha256": "1" * 64,
        "model": "made-up",
    }
    job = {"label": "public", "generated": "cloud", "models": {"made-up": "cloud"}, "cost_usd": 0}
    save_hunts(workspace, found, job)
    return workspace


def run(
    ws: Path,
    monkeypatch: pytest.MonkeyPatch,
    judge: Callable[[str], LabResult],
    *replies: Any,
    args: tuple[str, ...] = ("--public-by", "ana", "--no-sigma"),
) -> tuple[Any, Replies]:
    class FakeLab:
        def run(self, text: str) -> LabResult:
            return LabResult(error=judge(text).error)

        def test(self, text: str, scenario: dict[str, Any]) -> LabResult:
            assert scenario["match"] == [EVENT]
            return judge(text)

    provider = Replies(*replies)
    monkeypatch.setattr(command, "_provider", lambda: provider)
    monkeypatch.setattr(command, "lab", lambda: nullcontext(FakeLab()))
    report = str(ws.parent / "report.txt")
    return CliRunner().invoke(app, ["test-hunts", report, *args]), provider


def entry(ws: Path, hunt_id: str) -> dict[str, Any]:
    record = json.loads((ws / "queries" / hunt_id / RECORD).read_text())
    return dict(record["queries"]["hunt.eql"])


def draft(ws: Path, hunt_id: str) -> str:
    return next((ws / "hunts").rglob(f"{hunt_id}.md")).read_text()


def test_hunts_that_find_their_events_can_be_approved_and_wrong_matches_are_shown(
    ws: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    noisy = LabResult(also_matches=("lookalike: Updater",))
    result, provider = run(
        ws, monkeypatch, lambda text: noisy if "two" in text else LabResult(), scenarios(1, 2)
    )
    assert result.exit_code == 0, result.output
    assert len(provider.asked) == 1  # nothing to repair
    assert query("one.exe") not in provider.asked[0]  # the writer never sees a query
    assert "finds its test events in the lab;" in draft(ws, "H-0001")
    assert "also matches lookalike: Updater" in draft(ws, "H-0002")
    assert "lookalike: Updater" in result.output
    assert generated_query_blockers(ws, "H-0001") == generated_query_blockers(ws, "H-0002") == []
    assert json.loads((ws / "queries/H-0001" / EVENTS_FILE).read_text())["match"] == [EVENT]


@pytest.mark.parametrize(
    ("bad", "reason"),
    [
        (LabResult(error="1st argument must be [ip]"), "1st argument must be [ip]"),
        (LabResult(missed=True), "process.name"),
    ],
)
def test_a_refused_or_blind_hunt_is_repaired_once_as_a_new_version(
    ws: Path, monkeypatch: pytest.MonkeyPatch, bad: LabResult, reason: str
) -> None:
    result, provider = run(
        ws,
        monkeypatch,
        lambda text: bad if "two.exe" in text else LabResult(),
        scenarios(1, 2),
        fixed("three.exe"),
    )
    assert result.exit_code == 0, result.output
    assert len(provider.asked) == 2
    assert reason in provider.asked[1]
    assert "Updater" not in provider.asked[1]  # a repair must not be fitted to the harmless events
    assert "H-0003 replaces H-0002" in result.output
    assert entry(ws, "H-0002")["lab"] == "failed"  # the old version is kept, as it was
    assert generated_query_blockers(ws, "H-0002")
    assert entry(ws, "H-0003")["lab"] == "passed"
    assert (ws / "queries/H-0003/hunt.eql").read_text().strip() == query("three.exe")
    assert generated_query_blockers(ws, "H-0003") == []


def test_a_repair_that_still_fails_blocks_the_hunt(
    ws: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    result, provider = run(
        ws,
        monkeypatch,
        lambda text: LabResult() if "one.exe" in text else LabResult(missed=True),
        scenarios(1, 2),
        fixed("three.exe"),
    )
    assert result.exit_code == 1
    assert len(provider.asked) == 2
    assert not (ws / "queries/H-0003").exists()
    assert "missed its test events" in draft(ws, "H-0002")
    assert "did not pass its lab run" in " ".join(generated_query_blockers(ws, "H-0002"))


def test_a_hunt_without_usable_events_is_only_run_and_says_so(
    ws: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    result, _ = run(ws, monkeypatch, lambda text: LabResult(), scenarios(1))
    assert result.exit_code == 0, result.output
    assert entry(ws, "H-0002")["lab"] == "passed"
    assert "no test events: the writer left this hunt out" in draft(ws, "H-0002")
    assert "1 without test events" in result.output


def test_a_failed_model_call_still_records_whether_the_queries_run(
    ws: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    result, _ = run(ws, monkeypatch, lambda text: LabResult(), RuntimeError("busy"))
    assert "no test events" in draft(ws, "H-0001")
    assert entry(ws, "H-0001")["lab"] == "passed"
    assert "RuntimeError" in result.output


def test_a_broken_lab_records_nothing(ws: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    def broken(text: str) -> LabResult:
        raise RuntimeError("Docker start failed")

    before = (ws / "queries/H-0001" / RECORD).read_bytes()
    result, _ = run(ws, monkeypatch, broken, scenarios(1, 2))
    assert result.exit_code == 1
    assert (ws / "queries/H-0001" / RECORD).read_bytes() == before


def test_a_lab_that_cannot_start_costs_nothing(ws: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    provider = Replies(scenarios(1, 2))
    monkeypatch.setattr(command, "_provider", lambda: provider)

    def broken() -> Any:
        raise RuntimeError("Docker create failed")

    monkeypatch.setattr(command, "lab", broken)
    args = ["test-hunts", str(ws.parent / "report.txt"), "--public-by", "ana"]
    assert CliRunner().invoke(app, args).exit_code == 1
    assert provider.asked == []


def test_nothing_is_sent_for_a_private_report_or_another_reports_hunt(
    ws: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    result, provider = run(ws, monkeypatch, lambda text: LabResult(), args=())
    assert result.exit_code == 2 and provider.asked == []
    (ws.parent / "report.txt").write_text("Something else.")
    result, provider = run(ws, monkeypatch, lambda text: LabResult())
    assert result.exit_code == 2 and provider.asked == []


WITH_SIGMA = ("--public-by", "ana")


def rules(*names: str) -> dict[str, Any]:
    logsource = {"category": "process_creation", "product": "windows"}
    return {
        "rules": [
            {
                "number": number,
                "logsource": logsource,
                "detection": {"s": {"Image|endswith": f"\\{name}"}, "condition": "s"},
            }
            for number, name in enumerate(names, 1)
        ]
    }


def test_a_sigma_version_that_behaves_the_same_is_saved_as_a_document(
    ws: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    different = LabResult(also_matches=("near miss 1: another",))
    result, provider = run(
        ws,
        monkeypatch,
        lambda text: different if "\\two.exe" in text else LabResult(),
        scenarios(1, 2),
        rules("one.exe", "two.exe"),
        args=WITH_SIGMA,
    )
    assert result.exit_code == 0, result.output
    assert len(provider.asked) == 2
    text = (ws / "queries/H-0001" / SIGMA_FILE).read_text()
    assert "Image|endswith" in text and "Splunk" in text and "Not run on" in text
    assert SIGMA_FILE in draft(ws, "H-0001")
    assert not (ws / "queries/H-0002" / SIGMA_FILE).exists()
    assert "No Sigma version: in the lab it behaves differently" in draft(ws, "H-0002")
    assert "1 of 2 hunts also in Sigma" in result.output
    # Nothing that deploys or searches queries may pick up a conversion nobody has run.
    names = {path.name for path in (ws / "queries/H-0001").iterdir()}
    assert names == {RECORD, "hunt.eql", EVENTS_FILE, SIGMA_FILE}
    assert generated_query_blockers(ws, "H-0001") == generated_query_blockers(ws, "H-0002") == []


def test_only_hunts_that_found_their_events_get_a_sigma_version(
    ws: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    result, provider = run(
        ws, monkeypatch, lambda text: LabResult(), scenarios(1), rules("one.exe"), args=WITH_SIGMA
    )
    assert result.exit_code == 0, result.output
    assert query("one.exe").replace('"', '\\"') in provider.asked[1]
    assert "two.exe" not in provider.asked[1]
    assert (ws / "queries/H-0001" / SIGMA_FILE).exists()


def test_a_repaired_hunt_gets_the_sigma_version_of_its_new_query(
    ws: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    result, provider = run(
        ws,
        monkeypatch,
        lambda text: LabResult(missed=True) if "two.exe" in text else LabResult(),
        scenarios(1, 2),
        fixed("three.exe"),
        rules("one.exe", "three.exe"),
        args=WITH_SIGMA,
    )
    assert result.exit_code == 0, result.output
    assert "three.exe" in provider.asked[2] and "two.exe" not in provider.asked[2]
    assert "three.exe" in (ws / "queries/H-0003" / SIGMA_FILE).read_text()
    assert not (ws / "queries/H-0002" / SIGMA_FILE).exists()


def test_a_sigma_failure_never_costs_the_lab_results(
    ws: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    result, _ = run(
        ws,
        monkeypatch,
        lambda text: LabResult(),
        scenarios(1, 2),
        RuntimeError("x"),
        args=WITH_SIGMA,
    )
    assert result.exit_code == 0, result.output
    assert "No Sigma version: the call failed (RuntimeError)" in draft(ws, "H-0001")

    def stuck(text: str) -> LabResult:
        if "\\" in text:
            raise RuntimeError("HTTP 500")
        return LabResult()

    result, _ = run(
        ws, monkeypatch, stuck, scenarios(1, 2), rules("one.exe", "two.exe"), args=WITH_SIGMA
    )
    assert result.exit_code == 0, result.output
    assert "No Sigma version: the lab did not finish it" in draft(ws, "H-0001")
    assert entry(ws, "H-0001")["lab"] == "passed"


def test_reaching_the_cost_cap_keeps_what_the_lab_had_finished(
    ws: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def judge(text: str) -> LabResult:
        monkeypatch.setenv("HECATE_RUN_COST_CAP_USD", "0.0001")  # the next call is refused
        return LabResult()

    # Outside the job that conftest puts around every test: only the outermost job stops at its end.
    result, provider = contextvars.Context().run(
        run, ws, monkeypatch, judge, scenarios(1, 2), rules("x"), args=WITH_SIGMA
    )
    assert result.exit_code == 1
    assert len(provider.asked) == 1
    assert "Stopped early" in result.output and "cap" in result.output
    assert "finds its test events in the lab" in draft(ws, "H-0001")
    assert "No Sigma version: the call failed (CostCapError)" in draft(ws, "H-0001")


def test_a_hunt_without_new_events_keeps_its_earlier_tested_result(
    ws: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    run(ws, monkeypatch, lambda text: LabResult(), scenarios(1, 2))
    before = (ws / "queries/H-0001" / RECORD).read_bytes()
    result, _ = run(ws, monkeypatch, lambda text: LabResult(), RuntimeError("busy"))
    assert result.exit_code == 0, result.output
    assert (ws / "queries/H-0001" / RECORD).read_bytes() == before
    assert "H-0001: no new test events, so its earlier result stays" in result.output
