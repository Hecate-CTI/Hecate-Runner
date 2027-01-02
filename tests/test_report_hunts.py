"""Saving and rewriting hunts written straight from a report. The model's replies are made up."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from hecate_agent.core.llm_provider import LLMProvider, LLMResponse
from hecate_agent.core.report_hunts import elastic_fields
from typer.testing import CliRunner

from hecate_runner.cli import app
from hecate_runner.commands import report_hunts as command
from hecate_runner.deploy_safety import live_deploy_blockers
from hecate_runner.generated_queries import RECORD, generated_query_blockers
from hecate_runner.lifecycle import parse_hunt_frontmatter
from hecate_runner.report_drafts import _hunt_text, _summary_text, read_summary, saved_hunt

REPORT = "The loader ran schtasks /create every 15 minutes.\nIt then slept."
GOOD = {
    "title": 'Task "Updater"\nstatus: active',
    "query": 'process where process.name : "schtasks.exe"',
    "quote": "The loader ran schtasks /create",
}
OTHER = GOOD | {"title": "Loader", "query": 'process where process.name : "loader.exe"'}
BAD = GOOD | {"title": "Bad", "query": 'any where acme.thing == "x"'}
ANSWER = {
    "hunts": [GOOD, OTHER, BAD],
    "not_covered": [{"behaviour": "Sleeping", "reason": "no field for it", "parts": [2]}],
    "context": ["The attacker's panel"],
}


class Replies(LLMProvider):
    provider_name = "test"
    model = "made-up"

    def __init__(self, *replies: Any) -> None:
        self.replies = list(replies)
        self.asked: list[str] = []

    def complete(self, messages: Any, max_tokens: int = 4096, temperature: float = 0.7) -> Any:
        self.asked.append(messages[-1]["content"])
        return LLMResponse(
            text=json.dumps(self.replies.pop(0)),
            input_tokens=1,
            output_tokens=1,
            model=self.model,
            duration_ms=1,
            cost_usd=0.0,
        )


@pytest.fixture
def ws(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    workspace = tmp_path / "ws"
    for name in ("hunts", "queries", "research"):
        (workspace / name).mkdir(parents=True)
    (tmp_path / "report.txt").write_text(REPORT)
    monkeypatch.setenv("HECATE_WORKSPACE", str(workspace))
    monkeypatch.setenv("HECATE_RUNNER_REPORT_HUNTS_ENABLED", "true")
    monkeypatch.setenv("PYTHON_DOTENV_DISABLED", "1")
    # The eql package is installed only for Core's own tests.
    monkeypatch.setattr("hecate_agent.core.report_hunts._parse_eql", lambda query: ("eql", None))
    return workspace


def run(monkeypatch: pytest.MonkeyPatch, args: list[str], *replies: Any) -> tuple[Any, Replies]:
    provider = Replies(*replies)
    monkeypatch.setattr(command, "_provider", lambda: provider)
    return CliRunner().invoke(app, args), provider


def write(ws: Path, monkeypatch: pytest.MonkeyPatch, *extra: str) -> tuple[Any, Replies]:
    args = ["report-hunts", str(ws.parent / "report.txt"), "--public-by", "ana", *extra]
    return run(monkeypatch, args, ANSWER, {"hunts": [BAD | {"number": 1}]})


def hunt(ws: Path, hunt_id: str) -> str:
    return next((ws / "hunts").rglob(f"{hunt_id}.md")).read_text()


def test_it_is_off_by_default(ws: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("HECATE_RUNNER_REPORT_HUNTS_ENABLED")
    result, provider = write(ws, monkeypatch)
    assert result.exit_code == 2
    assert provider.asked == []


def test_an_unlabelled_report_is_refused_before_any_call(
    ws: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    result, provider = run(monkeypatch, ["report-hunts", str(ws.parent / "report.txt")], ANSWER)
    assert result.exit_code == 2
    assert provider.asked == []


def test_each_hunt_is_saved_with_its_query_quote_and_checks(
    ws: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    result, _ = write(ws, monkeypatch)
    assert result.exit_code == 0, result.output
    assert sorted(path.stem for path in (ws / "hunts").rglob("H-*.md")) == ["H-0001", "H-0002"]
    text = hunt(ws, "H-0001")
    fields, _, body = parse_hunt_frontmatter(text)
    assert fields["status"] == "planning", "a title cannot change the hunt's status"
    assert fields["readiness"] == "unvalidated"
    assert fields["data_label"] == "public"
    assert fields["source_claims_reviewed"] is False
    assert GOOD["quote"] in body and GOOD["query"] in body
    folder = ws / "queries" / "H-0001"
    assert (folder / "hunt.eql").read_text() == GOOD["query"] + "\n"
    saved = json.loads((folder / RECORD).read_text())
    assert saved["model"] == "made-up"
    assert len(saved["report_sha256"]) == len(saved["prompt_sha256"]) == 64
    assert generated_query_blockers(ws, "H-0001") == []


def test_a_new_hunt_is_not_deployable(ws: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    write(ws, monkeypatch)
    reasons = " ".join(live_deploy_blockers(ws, "H-0001"))
    assert "approval required" in reasons
    assert "unvalidated" in reasons


def test_without_a_parser_a_hunt_says_so_and_needs_a_lab_run(
    ws: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("hecate_agent.core.report_hunts._parse_eql", lambda query: ("", None))
    result, _ = write(ws, monkeypatch)
    assert "2 not checked by a parser" in result.output
    assert "needs a lab run" in hunt(ws, "H-0001")
    assert "lab run" in generated_query_blockers(ws, "H-0001")[0]


def test_gaps_rejected_hunts_and_context_are_shown(
    ws: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    result, _ = write(ws, monkeypatch)
    summary = next((ws / "research").glob("report-*.md"))
    text = summary.read_text()
    for shown in ("Sleeping", "no field for it", "Bad", "acme.thing", "attacker's panel", "H-0002"):
        assert shown in text
    assert summary.name in hunt(ws, "H-0001")
    assert "1 gap" in result.output and "1 rejected" in result.output


def test_the_same_report_is_not_paid_for_twice_by_accident(
    ws: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    write(ws, monkeypatch)
    result, provider = write(ws, monkeypatch)
    assert result.exit_code == 2
    assert provider.asked == []
    result, _ = write(ws, monkeypatch, "--again")
    assert result.exit_code == 0
    assert len(list((ws / "research").glob("report-*.md"))) == 2


def test_text_from_the_report_cannot_break_out_of_its_place(
    ws: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    query = 'process where process.name : "a```b"'
    gap = {"behaviour": "x\n# Approved\n", "reason": "<script>y"}
    answer = {"hunts": [GOOD | {"query": query}], "not_covered": [gap, "odd", 3], "context": [{}]}
    args = ["report-hunts", str(ws.parent / "report.txt"), "--public-by", "ana"]
    result, _ = run(monkeypatch, args, answer)
    assert result.exit_code == 0, result.output
    assert "````" in hunt(ws, "H-0001")
    text = next((ws / "research").glob("report-*.md")).read_text()
    assert "\n# Approved" not in text
    assert "<script>" not in text


def rewrite(ws: Path, monkeypatch: pytest.MonkeyPatch, *replies: Any, by: str = "ana") -> Any:
    args = ["rewrite-hunt", "H-0001", str(ws.parent / "report.txt"), "--note", "Name the parent."]
    return run(monkeypatch, [*args, "--public-by", by] if by else args, *replies)


def test_a_note_makes_a_new_hunt_and_keeps_the_old_one(
    ws: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    write(ws, monkeypatch)
    query = 'process where process.parent.name : "loader.exe"'
    result, provider = rewrite(ws, monkeypatch, {"hunts": [GOOD | {"query": query}]})
    assert result.exit_code == 0, result.output
    assert "Name the parent." in provider.asked[0]
    assert (ws / "queries/H-0003/hunt.eql").read_text() == query + "\n"
    assert (ws / "queries/H-0001/hunt.eql").read_text() == GOOD["query"] + "\n"
    new = json.loads((ws / "queries/H-0003" / RECORD).read_text())
    assert (new["rewrites"], new["note"]) == ("H-0001", "Name the parent.")
    old = parse_hunt_frontmatter(hunt(ws, "H-0001"))[0]
    assert old["review_decision"] == "rejected"
    assert "H-0003" in old["review_reason"]


def test_a_rewrite_that_fails_its_checks_changes_nothing(
    ws: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    write(ws, monkeypatch)
    before = hunt(ws, "H-0001")
    result, _ = rewrite(ws, monkeypatch, {"hunts": [BAD]}, {"hunts": [BAD | {"number": 1}]})
    assert result.exit_code == 1
    assert "acme.thing" in result.output
    assert hunt(ws, "H-0001") == before
    assert not (ws / "queries" / "H-0003").exists()


@pytest.mark.parametrize(
    ("reply", "shown"),
    [
        (
            {
                "hunts": [],
                "not_covered": [{"behaviour": "Note", "reason": "No\x1b[2J account\nis named."}],
            },
            ["The model wrote no new version", "No[2J account is named."],
        ),
        ({"hunts": [], "not_covered": [{"behaviour": "Note"}, "Too vague"]}, ["Too vague"]),
        ({"hunts": []}, ["The model wrote no new version and gave no reason"]),
        (
            {"hunts": [GOOD, OTHER]},
            ["The model wrote 2 versions", "Loader", GOOD["query"], OTHER["query"]],
        ),
    ],
)
def test_a_rewrite_that_is_not_one_hunt_says_why_and_changes_nothing(
    ws: Path, monkeypatch: pytest.MonkeyPatch, reply: dict[str, Any], shown: list[str]
) -> None:
    write(ws, monkeypatch)
    before = hunt(ws, "H-0001")
    result, _ = rewrite(ws, monkeypatch, reply)
    assert result.exit_code == 1
    assert all(text in result.output for text in shown), result.output
    assert "\x1b" not in result.output
    assert hunt(ws, "H-0001") == before
    assert not (ws / "queries" / "H-0003").exists()


def test_a_rewrite_needs_the_same_public_report_and_a_hunt_awaiting_review(
    ws: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    write(ws, monkeypatch)
    assert rewrite(ws, monkeypatch, by="")[0].exit_code == 2
    (ws.parent / "report.txt").write_text("Another report.")
    result, provider = rewrite(ws, monkeypatch)
    assert result.exit_code == 2 and "not the report" in result.output
    (ws.parent / "report.txt").write_text(REPORT)
    assert rewrite(ws, monkeypatch, {"hunts": [OTHER]})[0].exit_code == 0
    result, provider = rewrite(ws, monkeypatch)
    assert result.exit_code == 2 and provider.asked == []


def test_an_inventory_is_matched_locally_never_sent_and_recorded(
    ws: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from hecate_agent.core.field_inventory import (
        FIELD_INVENTORY_SCHEMA_VERSION,
        FieldEntry,
        FieldInventory,
    )

    draft_inv = FieldInventory(
        schema_version=FIELD_INVENTORY_SCHEMA_VERSION,
        status="declared",
        draft=True,
        source="secret-customer-export.json",
        source_sha256="a" * 64,
        indices=("private-tenant-index",),
        notes="DO-NOT-SEND-NOTE",
        fields={
            "process.name": FieldEntry(type="keyword"),
            "acme.private_field": FieldEntry(type="keyword"),
            "o365.audit.Parameters": FieldEntry(
                type="object", searchable=False, indexed=False, enabled=False
            ),
        },
    )
    inv_path = ws.parent / "draft_inventory.json"
    draft_inv.write_json(inv_path)

    lacking = {
        "title": "Lookup of the panel",
        "query": 'network where dns.question.name == "a.example"',
        "quote": GOOD["quote"],
    }
    result, provider = run(
        monkeypatch,
        [
            "report-hunts",
            str(ws.parent / "report.txt"),
            "--public-by",
            "ana",
            "--inventory",
            str(inv_path),
        ],
        {"hunts": [GOOD, lacking], "not_covered": [], "context": []},
    )
    assert result.exit_code == 0, result.output
    # A client's field list describes its systems, so none of it goes to the model.
    prompt_fields = provider.asked[0].split("FIELDS\n", 1)[1].split("\n\n", 1)[0].split()
    assert set(prompt_fields) == set(elastic_fields())
    for private in ("acme", "secret-customer-export", "private-tenant-index", "DO-NOT-SEND-NOTE"):
        assert private not in provider.asked[0]
    assert len(provider.asked) == 1
    assert not (ws / "queries/H-0002").exists()

    saved = json.loads((ws / "queries/H-0001" / RECORD).read_text())
    assert saved["inventory_status"] == "declared"
    assert saved["inventory_draft"] is True
    assert saved["inventory_source_sha256"] == "a" * 64
    assert saved["queries"]["hunt.eql"]["inventory_status"] == "declared"
    assert saved["queries"]["hunt.eql"]["inventory_draft"] is True
    assert saved["queries"]["hunt.eql"]["inventory_source_sha256"] == "a" * 64
    text = hunt(ws, "H-0001")
    assert "fields from declared inventory (draft)" in text
    assert "Field inventory: declared (draft)" in text
    summary_text = next((ws / "research").glob("report-*.md")).read_text()
    assert "Field inventory: declared (draft)" in summary_text
    assert "Lookup of the panel: your field inventory has no dns.question.name" in summary_text

    # Symlink / missing / empty-queryable inventories fail closed before any model call.
    sym_path = ws.parent / "sym_inventory.json"
    sym_path.symlink_to(inv_path)
    res_sym, prov_sym = run(
        monkeypatch,
        [
            "report-hunts",
            str(ws.parent / "report.txt"),
            "--public-by",
            "ana",
            "--inventory",
            str(sym_path),
        ],
    )
    assert res_sym.exit_code == 2 and prov_sym.asked == []

    empty_inv = FieldInventory(
        schema_version=FIELD_INVENTORY_SCHEMA_VERSION,
        status="declared",
        draft=True,
        fields={"raw": FieldEntry(type="text", searchable=False, indexed=False, enabled=False)},
    )
    empty_path = ws.parent / "empty_inventory.json"
    empty_inv.write_json(empty_path)
    res_empty, prov_empty = run(
        monkeypatch,
        [
            "report-hunts",
            str(ws.parent / "report.txt"),
            "--public-by",
            "ana",
            "--inventory",
            str(empty_path),
        ],
    )
    assert res_empty.exit_code == 2 and prov_empty.asked == []

    # rewrite-hunt refuses omitting --inventory on an inventory-scoped hunt.
    res_missing, prov_missing = run(
        monkeypatch,
        [
            "rewrite-hunt",
            "H-0001",
            str(ws.parent / "report.txt"),
            "--note",
            "Keep it short.",
            "--public-by",
            "ana",
        ],
    )
    assert res_missing.exit_code == 2 and "--inventory" in res_missing.output
    assert prov_missing.asked == []

    # rewrite-hunt forwards --inventory and records verified status.
    verified_inv = FieldInventory(
        schema_version=FIELD_INVENTORY_SCHEMA_VERSION,
        status="verified",
        draft=False,
        source_sha256="b" * 64,
        fields={"process.name": FieldEntry(type="keyword")},
    )
    ver_path = ws.parent / "verified_inventory.json"
    verified_inv.write_json(ver_path)
    res_rw, prov_rw = run(
        monkeypatch,
        [
            "rewrite-hunt",
            "H-0001",
            str(ws.parent / "report.txt"),
            "--note",
            "Keep it short.",
            "--public-by",
            "ana",
            "--inventory",
            str(ver_path),
        ],
        {"hunts": [GOOD]},
    )
    assert res_rw.exit_code == 0, res_rw.output
    assert "inventory" not in prov_rw.asked[0]
    rewritten = json.loads((ws / "queries/H-0002" / RECORD).read_text())
    assert rewritten["inventory_status"] == "verified"
    assert rewritten["inventory_draft"] is False
    assert rewritten["inventory_source_sha256"] == "b" * 64
    assert "fields from verified inventory;" in hunt(ws, "H-0002")


def test_a_draft_keeps_the_report_apart_from_what_hecate_added() -> None:
    checks = {"parses": True, "unknown_fields": [], "quote_in_report": True}
    lines = [f"/tmp/one{n} was <written>." for n in range(12)]
    shown = GOOD | checks | {"value_lines": lines, "added": "It *runs*.", "not_in_report": ["sh"]}
    found = {"report_sha256": "0" * 64}
    job = {"label": "public", "generated": "cloud", "models": {"m": "cloud"}, "cost_usd": 0.0}
    text = _hunt_text("H-0001", shown, found, job, "")
    basis = text.split("## What it rests on")[1].split("## Source")[0]
    assert f"> {GOOD['quote']}" in basis and "> /tmp/one9 was &lt;written&gt;." in basis
    assert "one10" not in basis and "2 more in `queries/H-0001/generated.json`" in basis
    assert "Hecate's own reasoning, not in the report: It \\*runs\\*." in basis
    assert "Not in the report: sh" in basis

    plain = _hunt_text("H-0001", GOOD | checks, found, job, "").split("## What it rests on")[1]
    assert "reasoning" not in plain and "Not in the report" not in plain


def test_the_summary_lists_the_parts_that_were_set_aside() -> None:
    found = {
        "report_sha256": "0" * 64,
        "hunts": [],
        "rejected": [],
        "not_covered": [],
        "context": [],
    }
    job = {"label": "public", "generated": "cloud", "models": {"m": "cloud"}, "cost_usd": 0.0}
    text = _summary_text([], found | {"nothing_to_hunt": ["About us. We sell things."]}, job)
    assert "## Parts with nothing to hunt\n\n- About us. We sell things." in text
    assert read_summary(text) == ([], [])
    assert "Parts with nothing" not in _summary_text([], found, job)


def test_a_rewrite_starts_from_every_quote(ws: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    write(ws, monkeypatch)
    path = ws / "queries/H-0001" / RECORD
    saved = json.loads(path.read_text())
    entry = saved["queries"]["hunt.eql"]
    entry |= {
        "quotes": [GOOD["quote"], "It then slept."],
        "quote": f"{GOOD['quote']}\nIt then slept.",
    }
    path.write_text(json.dumps(saved))
    asked: list[Any] = []

    def rewrite(text: str, old: dict[str, Any], *_: Any, **__: Any) -> None:
        asked.append(old)
        raise RuntimeError("stop here")

    monkeypatch.setattr(command, "rewrite_hunt", rewrite)
    args = [
        "rewrite-hunt",
        "H-0001",
        str(ws.parent / "report.txt"),
        "--note",
        "x",
        "--public-by",
        "ana",
    ]
    run(monkeypatch, args)
    assert asked[0]["quotes"] == [GOOD["quote"], "It then slept."]
    assert saved_hunt(ws, "H-0001")[1]["quotes"] == asked[0]["quotes"]
