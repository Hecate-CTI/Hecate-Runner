"""Commands that write Elastic hunts straight from a public report, and rewrite one from a note."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

import typer
from hecate_agent.core import data_rules
from hecate_agent.core.report_hunts import rewrite_hunt, write_hunts

from hecate_runner.commands.behaviors import input_label, reports
from hecate_runner.config import Settings
from hecate_runner.generated_queries import RECORD
from hecate_runner.lifecycle import find_hunt_path, parse_hunt_frontmatter
from hecate_runner.report_drafts import QUERY_FILE, earlier_runs, save_hunts
from hecate_runner.slack_bot import review_hunt
from hecate_runner.workspace_paths import normalize_hunt_id, query_directory, read_artifact

_PUBLIC_BY = typer.Option(
    "", "--public-by", metavar="NAME", help="Your name, to confirm that this input is public."
)


def _provider() -> Any:
    """The workspace's model for reading reports."""
    from hecate_agent.core.llm_router import create_router

    return create_router().provider_for(capability="source_extraction")


def _stop(message: str, code: int = 2) -> typer.Exit:
    typer.echo(message, err=True)
    return typer.Exit(code)


def _ready(public_by: str) -> Path:
    settings = Settings()
    if not settings.report_hunts_enabled:
        raise _stop("This is off. Set HECATE_RUNNER_REPORT_HUNTS_ENABLED=true to try it.")
    if input_label(public_by) != data_rules.PUBLIC:
        raise _stop(
            "This sends the report to a cloud model, so it takes public reports only. "
            "Add --public-by NAME if a person has confirmed it is public."
        )
    return Path(settings.hecate_workspace)


def _report(path: Path) -> tuple[str, str]:
    try:
        files, _ = reports(path)
    except (OSError, ValueError) as exc:
        raise _stop(f"Could not read the report: {exc}") from exc
    if len(files) != 1:
        raise _stop("Give one report at a time")
    text = next(iter(files.values()))
    return text, hashlib.sha256(text.encode()).hexdigest()


def _count(number: int, noun: str) -> str:
    return f"{number} {noun}" + ("" if number == 1 else "s")


def report_hunts_command(
    report: Path,
    public_by: str = _PUBLIC_BY,
    again: bool = typer.Option(False, "--again", help="Run a report that was already run."),
) -> None:
    """Write Elastic hunts from one public report, each saved as a draft to review."""
    workspace = _ready(public_by)
    text, digest = _report(report)
    if (earlier := earlier_runs(workspace, digest)) and not again:
        raise _stop(
            f"This report was already run: research/{earlier[-1].name}. Add --again to pay for another run."
        )
    try:
        with data_rules.job(data_rules.PUBLIC) as job:
            found = write_hunts(text, _provider())
    except Exception as exc:
        raise _stop(f"No hunts were written: {type(exc).__name__}: {exc}", 1) from exc
    ids, summary = save_hunts(workspace, found, job.summary())
    unchecked = sum(hunt["parses"] is None for hunt in found["hunts"])
    typer.echo(
        f"{_count(len(ids), 'hunt')} to review ({unchecked} not checked by a parser), "
        f"{_count(len(found['not_covered']), 'gap')}, {len(found['rejected'])} rejected, "
        f"${job.summary()['cost_usd']:.2f}. Read research/{summary} first."
    )


def rewrite_hunt_command(
    hunt_id: str,
    report: Path,
    note: str = typer.Option(..., "--note", help="What to change. It is sent to the model."),
    public_by: str = _PUBLIC_BY,
) -> None:
    """Write a new version of one hunt from your note. The old one is kept and marked rejected."""
    workspace = _ready(public_by)
    text, digest = _report(report)
    try:
        hunt_id = normalize_hunt_id(hunt_id)
        folder = query_directory(workspace, hunt_id)
        saved = json.loads(read_artifact(folder / RECORD, workspace))
        entry = saved["queries"][QUERY_FILE]
        old = {"title": entry["title"], "quote": entry["quote"]}
        old["query"] = read_artifact(folder / QUERY_FILE, workspace).strip()
        path = find_hunt_path(workspace, hunt_id)
        status = parse_hunt_frontmatter(read_artifact(path, workspace))[0]["status"] if path else ""
    except (OSError, ValueError, KeyError, TypeError) as exc:
        raise _stop(f"{hunt_id} was not written from a report, so it cannot be rewritten") from exc
    if saved.get("report_sha256") != digest:
        raise _stop(f"This is not the report {hunt_id} was written from")
    if status != "planning":
        raise _stop(f"{hunt_id} is {status or 'missing'}, not awaiting review")
    try:
        with data_rules.job(data_rules.PUBLIC) as job:
            found = rewrite_hunt(text, old, note, _provider())
    except Exception as exc:
        raise _stop(f"Nothing was changed: {type(exc).__name__}: {exc}", 1) from exc
    if len(found["hunts"]) != 1:
        why = "; ".join(problem for hunt in found["rejected"] for problem in hunt["problems"])
        raise _stop(f"Nothing was changed. No single new version passed its checks: {why}", 1)
    ids, _ = save_hunts(
        workspace, found | {"rewrites": hunt_id, "note": note}, job.summary(), summarize=False
    )
    reason = f"Rewritten as {ids[0]}: {note}"
    done = review_hunt(workspace, hunt_id, approve=False, reviewer=public_by, reason=reason)
    if not done["ok"]:
        raise _stop(f"{ids[0]} was written, but {hunt_id} could not be closed: {done['error']}", 1)
    typer.echo(f"{ids[0]} replaces {hunt_id}, which is kept as rejected.")
