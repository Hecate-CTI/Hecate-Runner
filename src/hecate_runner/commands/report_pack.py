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
from hecate_runner.report_drafts import (
    EVENTS_FILE,
    QUERY_FILE,
    SIGMA_FILE,
    earlier_runs,
    has_inventory,
    read_summary,
)
from hecate_runner.workspace_paths import (
    normalize_hunt_id,
    query_directory,
    read_artifact,
    write_unique_artifact,
)


def _inventory_chain_blocker(workspace: Path, hunt_id: str, saved: dict[str, Any]) -> str:
    """Refuse a rewritten hunt that lost inventory provenance from an ancestor."""
    if has_inventory(saved):
        return ""
    seen = {hunt_id}
    older = saved.get("rewrites")
    while isinstance(older, str) and older and older not in seen:
        seen.add(older)
        try:
            old_id = normalize_hunt_id(older)
            ancestor = json.loads(
                read_artifact(query_directory(workspace, old_id) / RECORD, workspace)
            )
        except (OSError, ValueError, TypeError):
            return f"cannot verify inventory provenance for ancestor {older}"
        if not isinstance(ancestor, dict):
            return f"cannot verify inventory provenance for ancestor {older}"
        if has_inventory(ancestor):
            return f"dropped field inventory provenance from {old_id}"
        older = ancestor.get("rewrites")
    return ""


def approved_report_hunt(workspace: Path, hunt_id: str) -> dict[str, Any]:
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
    if blocker := _inventory_chain_blocker(workspace, hunt_id, saved):
        raise ValueError(blocker)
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
            or not isinstance(events.get("match"), list)
            or not events["match"]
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
        **{
            key: entry[key]
            for key in ("quotes", "value_lines", "added", "not_in_report")
            if key in entry
        },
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


def _versions(records: dict[str, dict[str, Any]], hunt_id: str) -> list[str]:
    """A hunt and every hunt it was rewritten from, the first version last."""
    found = [hunt_id]
    while (older := records.get(found[-1], {}).get("rewrites")) and older not in found:
        found.append(older)
    return found


def _reports(workspace: Path, hunts: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """For each run of a report behind these hunts, what the hunts in the pack do not cover."""
    records = {}
    for path in sorted((workspace / "queries").glob(f"H-*/{RECORD}")):
        saved = json.loads(read_artifact(path, workspace))
        if isinstance(saved, dict):
            records[path.parent.name] = saved
    packed = {old for hunt in hunts for old in _versions(records, hunt["hunt_id"])}
    found: dict[str, dict[str, Any]] = {}
    for hunt in hunts:
        digest, first = hunt["report_sha256"], _versions(records, hunt["hunt_id"])[-1]
        for path in earlier_runs(workspace, digest):
            text = read_artifact(path, workspace)
            if f"\n- Report digest: {digest}\n" not in text:
                continue
            ids, gaps = read_summary(text)
            if first in ids:
                break
        else:
            raise ValueError(f"{hunt['hunt_id']}: the list of gaps from its report is missing")
        if path.name in found:
            continue
        replaced = {saved.get("rewrites") for saved in records.values()}
        others = []
        for other, saved in records.items():
            # The newest version of each hunt from this run that nothing in the pack replaces.
            if other in packed | replaced or _versions(records, other)[-1] not in ids:
                continue
            file = find_hunt_path(workspace, other)
            status = parse_hunt_frontmatter(read_artifact(file, workspace))[0] if file else {}
            others.append(
                {
                    "hunt_id": other,
                    "title": (saved.get("queries") or {}).get(QUERY_FILE, {}).get("title"),
                    "status": status.get("status") or "missing",
                }
            )
        found[path.name] = {
            "report_sha256": digest,
            "not_covered": gaps,
            "hunts_not_in_pack": others,
            "summary": text,
        }
    return list(found.values())


def build_report_pack(workspace: Path, hunt_ids: list[str]) -> dict[str, Any]:
    """Validate the entire selection before writing anything."""
    hunts = []
    for hunt_id in dict.fromkeys(normalize_hunt_id(value) for value in hunt_ids):
        try:
            hunts.append(approved_report_hunt(workspace, hunt_id))
        except (ValueError, OSError) as exc:
            raise ValueError(f"{hunt_id}: {exc}") from exc
    if not hunts:
        raise ValueError("select at least one report hunt")
    try:
        reports = _reports(workspace, hunts)
    except (OSError, ValueError) as exc:
        raise ValueError(f"No pack without its list of gaps: {exc}") from exc
    return {"schema": "hecate-report-pack/1", "hunts": hunts, "reports": reports}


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
    gaps = sum(len(report["not_covered"]) for report in pack["reports"])
    others = sum(len(report["hunts_not_in_pack"]) for report in pack["reports"])
    typer.echo(
        f"Saved {len(pack['hunts'])} hunt(s) to {output}. Not covered: {gaps} gap{'s' * (gaps != 1)} "
        f"and {others} other hunt{'s' * (others != 1)} from the same report{'s' * (len(pack['reports']) != 1)}."
    )
