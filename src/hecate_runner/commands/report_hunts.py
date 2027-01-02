"""Commands that write Elastic hunts straight from a public report, and rewrite one from a note."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Annotated, Any

import typer
from hecate_agent.core import data_rules
from hecate_agent.core.field_inventory import FieldInventory, load_field_inventory
from hecate_agent.core.report_hunts import rewrite_hunt, write_hunts

from hecate_runner.commands.behaviors import input_label, reports
from hecate_runner.config import Settings
from hecate_runner.generated_queries import RECORD
from hecate_runner.lifecycle import find_hunt_path, parse_hunt_frontmatter
from hecate_runner.report_drafts import (
    QUERY_FILE,
    as_shown,
    awaiting_lab,
    earlier_runs,
    format_cost,
    has_inventory,
    save_hunts,
    save_lab_result,
)
from hecate_runner.report_lab import run_queries
from hecate_runner.slack_bot import review_hunt
from hecate_runner.workspace_paths import normalize_hunt_id, query_directory, read_artifact

_PUBLIC_BY = typer.Option(
    "",
    "--public-by",
    metavar="NAME",
    help="Your name, to confirm that this input (and any note) is public.",
)
_INVENTORY = typer.Option(
    None,
    "--inventory",
    metavar="PATH",
    help="The fields your data has (hecate.field_inventory.v1). It stays on this machine: hunts that need other fields are listed as gaps.",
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


def _load_inventory(path: Path | None) -> FieldInventory | None:
    if path is None:
        return None
    if path.is_symlink() or not path.is_file():
        raise _stop(f"Could not read the inventory: expected a regular file at {path}")
    try:
        inv = load_field_inventory(path)
    except (OSError, ValueError) as exc:
        raise _stop(f"Could not read the inventory: {exc}") from exc
    if not inv.queryable_fields():
        raise _stop("The inventory has no queryable fields")
    return inv


def _count(number: int, noun: str) -> str:
    return f"{number} {noun}" + ("" if number == 1 else "s")


def _no_rewrite(found: dict[str, Any]) -> str:
    """Why a rewrite did not end in one hunt, on lines that are safe to print."""

    def plain(value: Any) -> str:
        return "".join(char for char in " ".join(str(value).split()) if char.isprintable())

    if len(found["hunts"]) > 1:
        written = "".join(
            f"\n- {plain(hunt['title'])}: {plain(hunt['query'])}" for hunt in found["hunts"]
        )
        return (
            f"The model wrote {len(found['hunts'])} versions, and a rewrite must be one:{written}"
        )
    if found["rejected"]:
        problems = (problem for hunt in found["rejected"] for problem in hunt["problems"])
        return f"The new version failed its checks: {'; '.join(map(plain, problems))}"
    reasons = [
        plain(entry.get("reason") or "") if isinstance(entry, dict) else plain(entry)
        for entry in found["not_covered"]
    ]
    why = "; ".join(filter(None, reasons))
    return "The model wrote no new version" + (f": {why}" if why else " and gave no reason.")


def report_hunts_command(
    report: Path,
    public_by: str = _PUBLIC_BY,
    inventory: Path | None = _INVENTORY,
    again: bool = typer.Option(False, "--again", help="Run a report that was already run."),
) -> None:
    """Write Elastic hunts from one public report, each saved as a draft to review."""
    workspace = _ready(public_by)
    text, digest = _report(report)
    loaded_inventory = _load_inventory(inventory)
    if (earlier := earlier_runs(workspace, digest)) and not again:
        raise _stop(
            f"This report was already run: research/{earlier[-1].name}. Add --again to pay for another run."
        )
    try:
        with data_rules.job(data_rules.PUBLIC) as job:
            found = write_hunts(text, _provider(), inventory=loaded_inventory)
    except Exception as exc:
        raise _stop(f"No hunts were written: {type(exc).__name__}: {exc}", 1) from exc
    ids, summary = save_hunts(workspace, found, job.summary(), inventory=loaded_inventory)
    unchecked = sum(hunt["parses"] is None for hunt in found["hunts"])
    typer.echo(
        f"{_count(len(ids), 'hunt')} to review ({unchecked} not checked by a parser), "
        f"{_count(len(found['not_covered']), 'gap')}, {len(found['rejected'])} rejected, "
        f"{format_cost(job.summary()['cost_usd'])}. Read research/{summary} first."
    )


def rewrite_hunt_command(
    hunt_id: str,
    report: Path,
    note: str = typer.Option(..., "--note", help="What to change. It is sent to the model."),
    public_by: str = _PUBLIC_BY,
    inventory: Path | None = _INVENTORY,
) -> None:
    """Write a new version of one hunt from your note. The old one is kept and marked rejected."""
    workspace = _ready(public_by)
    text, digest = _report(report)
    loaded_inventory = _load_inventory(inventory)
    try:
        hunt_id = normalize_hunt_id(hunt_id)
        folder = query_directory(workspace, hunt_id)
        saved = json.loads(read_artifact(folder / RECORD, workspace))
        entry = saved["queries"][QUERY_FILE]
        old = as_shown(entry, read_artifact(folder / QUERY_FILE, workspace))
        path = find_hunt_path(workspace, hunt_id)
        status = parse_hunt_frontmatter(read_artifact(path, workspace))[0]["status"] if path else ""
    except (OSError, ValueError, KeyError, TypeError) as exc:
        raise _stop(f"{hunt_id} was not written from a report, so it cannot be rewritten") from exc
    if saved.get("report_sha256") != digest:
        raise _stop(f"This is not the report {hunt_id} was written from")
    if status != "planning":
        raise _stop(f"{hunt_id} is {status or 'missing'}, not awaiting review")
    if has_inventory(saved) and loaded_inventory is None:
        raise _stop(
            f"{hunt_id} used a field inventory; supply --inventory to rewrite it without dropping inventory checks"
        )
    try:
        with data_rules.job(data_rules.PUBLIC) as job:
            found = rewrite_hunt(text, old, note, _provider(), inventory=loaded_inventory)
    except Exception as exc:
        raise _stop(f"Nothing was changed: {type(exc).__name__}: {exc}", 1) from exc
    if len(found["hunts"]) != 1:
        raise _stop(f"Nothing was changed. {_no_rewrite(found)}", 1)
    ids, _ = save_hunts(
        workspace,
        found | {"rewrites": hunt_id, "note": note},
        job.summary(),
        summarize=False,
        inventory=loaded_inventory,
    )
    reason = f"Rewritten as {ids[0]}: {note}"
    done = review_hunt(workspace, hunt_id, approve=False, reviewer=public_by, reason=reason)
    if not done["ok"]:
        raise _stop(f"{ids[0]} was written, but {hunt_id} could not be closed: {done['error']}", 1)
    typer.echo(f"{ids[0]} replaces {hunt_id}, which is kept as rejected.")


def lab_check_command(
    hunt_ids: Annotated[
        list[str] | None,
        typer.Argument(
            help="Hunts to run. Without any, every report hunt that has no lab result yet."
        ),
    ] = None,
    inventory: Path | None = _INVENTORY,
) -> None:
    """Run the exact saved queries in a throwaway Elastic node with no network. Free, no model."""
    workspace = Path(Settings().hecate_workspace)
    loaded_inventory = _load_inventory(inventory)
    queries: dict[str, str] = {}
    skipped = 0
    if hunt_ids:
        for name in hunt_ids:
            try:
                hunt_id = normalize_hunt_id(name)
                queries[hunt_id] = awaiting_lab(workspace, hunt_id)
            except ValueError as exc:
                raise _stop(f"{name} cannot be run: {exc}") from exc
    else:
        for path in sorted((workspace / "queries").glob(f"H-*/{RECORD}")):
            try:
                entry = json.loads(read_artifact(path, workspace))["queries"][QUERY_FILE]
                if entry["lab"] is None:
                    queries[path.parent.name] = awaiting_lab(workspace, path.parent.name)
            except (OSError, ValueError, KeyError, TypeError):
                skipped += 1
    left_out = f" {_count(skipped, 'hunt')} not awaiting review left out." if skipped else ""
    if not queries:
        typer.echo("No hunt is waiting for a lab run." + left_out)
        return
    try:
        results = (
            run_queries(queries)
            if loaded_inventory is None
            else run_queries(queries, inventory=loaded_inventory)
        )
    except (RuntimeError, ValueError) as exc:
        raise _stop(f"Nothing was recorded, because the lab failed: {exc}", 1) from exc
    failed = 0
    for hunt_id, error in results.items():
        try:
            save_lab_result(workspace, hunt_id, queries[hunt_id], error, inventory=loaded_inventory)
        except ValueError as exc:
            error = f"not recorded, because {exc}"
        failed += bool(error)
        typer.echo(f"{hunt_id}: {error or 'runs'}")
    typer.echo(
        f"{len(results) - failed} of {_count(len(results), 'hunt')} "
        f"ran in the lab. This shows that Elastic accepts them, not that they find the activity.{left_out}"
    )
    if failed:
        raise typer.Exit(1)
