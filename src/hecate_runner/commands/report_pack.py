"""Export approved report hunts as a local review document."""

from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path
from typing import Annotated, Any

import typer

from hecate_runner.config import Settings
from hecate_runner.generated_queries import RECORD, SCHEMA, generated_query_blockers
from hecate_runner.lifecycle import find_hunt_path, parse_hunt_frontmatter
from hecate_runner.report_drafts import EVENTS_FILE, QUERY_FILE, SIGMA_FILE
from hecate_runner.workspace_paths import (
    normalize_hunt_id,
    query_directory,
    read_artifact,
    write_unique_artifact,
)


def _hunt(workspace: Path, hunt_id: str) -> dict[str, Any]:
    path = find_hunt_path(workspace, hunt_id)
    if path is None:
        raise ValueError("missing hunt")
    metadata, _, _ = parse_hunt_frontmatter(read_artifact(path, workspace))
    if (
        metadata.get("hunt_id") != hunt_id
        or metadata.get("status") != "active"
        or metadata.get("review_decision") != "approved"
    ):
        raise ValueError("requires an active hunt with analyst approval")

    if problems := generated_query_blockers(workspace, hunt_id):
        raise ValueError("; ".join(problems))
    folder = query_directory(workspace, hunt_id)
    saved = json.loads(read_artifact(folder / RECORD, workspace))
    if not isinstance(saved, dict) or saved.get("schema") != SCHEMA:
        raise ValueError("invalid report hunt record")
    digest = saved.get("report_sha256")
    if not isinstance(digest, str) or not re.fullmatch("[a-f0-9]{64}", digest):
        raise ValueError("missing or invalid report digest")
    queries = saved.get("queries")
    entry = queries.get(QUERY_FILE) if isinstance(queries, dict) else None
    if not isinstance(entry, dict):
        raise ValueError("missing hunt.eql record")
    # Bind the exact bytes exported, even if a file changed after the shared check.
    query = read_artifact(folder / QUERY_FILE, workspace)
    if not query.strip() or entry.get("sha256") != hashlib.sha256(query.encode()).hexdigest():
        raise ValueError("query changed after it was checked")
    quote = entry.get("quote")
    if not isinstance(quote, str) or not quote.strip() or entry.get("quote_in_report") is not True:
        raise ValueError("missing verified quote")
    run = entry.get("lab_run")
    if entry.get("lab") != "passed" or not isinstance(run, dict) or run.get("error"):
        raise ValueError("requires a passed lab run")
    matches = run.get("also_matches")
    if not isinstance(matches, list) or not all(isinstance(item, str) for item in matches):
        raise ValueError("missing lab warnings")
    warnings = [f"Also matches {match}" for match in matches]
    events = None
    if run.get("events") == "tested":
        events = json.loads(read_artifact(folder / EVENTS_FILE, workspace))
        if (
            not isinstance(events, dict)
            or not isinstance(events.get("events"), list)
            or not events["events"]
        ):
            raise ValueError("missing test events")
    else:
        warnings.append(run.get("events") or "Only execution was checked. No test events ran.")
    if saved.get("inventory_draft"):
        warnings.append("The field inventory is a draft.")
    if metadata.get("publish_override"):
        warnings.append(f"Publish override: {metadata['publish_override']}")
    hunt: dict[str, Any] = {
        "hunt_id": hunt_id,
        "reviewed_by": metadata.get("reviewed_by"),
        "reviewed_at": metadata.get("reviewed_at"),
        "query": query,
        "quote": quote,
        "report_sha256": digest,
        "lab": entry["lab"],
        "lab_run": run,
        "test_events": events,
        "warnings": warnings,
        "query_sha256": entry["sha256"],
        "title": entry.get("title"),
        "generation": {
            key: saved[key]
            for key in (
                "prompt_sha256",
                "model",
                "rewrites",
                "inventory_status",
                "inventory_draft",
                "inventory_source_sha256",
            )
            if key in saved
        },
    }
    sigma_path = folder / SIGMA_FILE
    if entry.get("sigma"):
        warnings.append(entry["sigma"])
    elif entry.get("sigma") == "" or sigma_path.exists() or sigma_path.is_symlink():
        hunt[SIGMA_FILE] = read_artifact(sigma_path, workspace)
        if not hunt[SIGMA_FILE].strip():
            raise ValueError("empty Sigma document")
        warnings.append("Sigma conversions were not run on other platforms.")
    return hunt


def build_report_pack(workspace: Path, hunt_ids: list[str]) -> dict[str, Any]:
    """Validate the entire selection before writing anything."""
    hunts = []
    for hunt_id in dict.fromkeys(normalize_hunt_id(value) for value in hunt_ids):
        try:
            hunts.append(_hunt(workspace, hunt_id))
        except (ValueError, OSError) as exc:
            raise ValueError(f"{hunt_id}: {exc}") from exc
    if not hunts:
        raise ValueError("select at least one report hunt")
    return {"schema": "hecate-report-pack/1", "hunts": hunts}


def report_pack_command(
    hunt_ids: list[str],
    output: Annotated[Path, typer.Option("--output", "-o", help="New JSON file.")],
) -> None:
    """Save approved report hunts and their lab evidence for review."""
    settings = Settings()
    try:
        if not settings.report_hunts_enabled:
            raise ValueError("Set HECATE_RUNNER_REPORT_HUNTS_ENABLED=true to try it.")
        pack = build_report_pack(Path(settings.hecate_workspace), hunt_ids)
        text = json.dumps(pack, ensure_ascii=False, indent=2, allow_nan=False) + "\n"
        write_unique_artifact(output.absolute(), text, output.absolute().parent)
    except (ValueError, OSError) as exc:
        typer.echo(str(exc), err=True)
        raise typer.Exit(2) from exc
    typer.echo(f"Saved {len(pack['hunts'])} hunt(s) to {output}")
