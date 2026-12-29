"""Extract private, review-only event candidates from local text and Hecate feed items."""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

import typer
from hecate_agent.core import data_rules
from hecate_agent.core.behavior_extraction import RESPONSE_SCHEMA, extract_behaviors
from hecate_agent.core.llm_router import create_router
from hecate_agent.core.source_extraction import SourceExtractionSession

from hecate_runner.report_input import read_report


def reports(source: Path) -> tuple[dict[str, str], int]:
    if source.is_symlink():
        raise ValueError("Supply a regular file or directory")
    paths = sorted(source.iterdir()) if source.is_dir() else [source]
    files: dict[str, str] = {}
    duplicates = 0
    for path in paths:
        if path.suffix not in {".txt", ".json"}:
            continue
        sha, text = read_report(path)
        if sha in files:
            duplicates += 1
            continue
        files[sha] = text
    if not files:
        raise ValueError("Supply a .txt report or Hecate .json feed item")
    return files, duplicates


def analyze(source: Path, session: SourceExtractionSession) -> dict[str, Any]:
    return analyze_reports(*reports(source), session)


def analyze_reports(
    texts: dict[str, str], duplicates: int, session: SourceExtractionSession
) -> dict[str, Any]:
    files = {sha: extract_behaviors(text, session) for sha, text in texts.items()}
    events = [e for item in files.values() for e in item["events"]]
    purposes = sum(e["claim"] == "reported_purpose" for e in events)
    return {
        "schema": "hecate.behaviors.v1",
        "status": "incomplete"
        if any(s["incomplete"] for s in files.values())
        else "review"
        if events
        else "no_candidates",
        "summary": {
            "sources": len(files),
            "duplicates": duplicates,
            "reported_activity": len(events) - purposes,
            "reported_purpose": purposes,
            "unselected_passages": sum(len(s["gaps"]) for s in files.values()),
            "unmapped_telemetry": sum(e["telemetry_candidate"] is None for e in events),
        },
        "model_usage": session.snapshot(),
        "sources": files,
    }


def model_session(max_calls: int, max_tokens: int) -> SourceExtractionSession:
    """The model the current job's label allows: Sonnet for public input, the local one otherwise."""
    provider: Any
    if data_rules.outside_allowed():
        provider = create_router().provider_for(capability="source_extraction")
    else:
        provider = data_rules.local_model()
        provider.response_schema = RESPONSE_SCHEMA
    return SourceExtractionSession(max_calls=max_calls, max_tokens=max_tokens, provider=provider)


def extract_command(
    source: Path,
    output: Path,
    max_calls: int = typer.Option(16, min=1, help="Total call limit across the whole input."),
    max_tokens: int = typer.Option(
        128000, min=1, help="Conservative prompt and generation budget."
    ),
    public_by: str = typer.Option(
        "", "--public-by", metavar="NAME", help="Your name, to label this input public."
    ),
) -> None:
    """Extract reviewable behaviors. Private input, the default, uses the local model only."""
    try:
        if output.suffix != ".json" or output.exists() or output.is_symlink():
            raise ValueError("Choose a new .json output path")
        if not output.parent.is_dir():
            raise ValueError("Output directory does not exist")
        with data_rules.job(data_rules.person_label(public_by)):
            session = model_session(max_calls, max_tokens)
            result = analyze(source, session)
        raw = (json.dumps(result, indent=2, ensure_ascii=False) + "\n").encode()
        with os.fdopen(
            os.open(output, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb"
        ) as stream:
            stream.write(raw)
        counts = result["summary"]
        typer.echo(
            f"{result['status']} | {counts['reported_activity']} reported activities | {counts['reported_purpose']} purposes | {counts['unselected_passages']} unselected passages | {session.calls} model calls"
        )
        if result["status"] == "incomplete":
            typer.echo(
                "Review issues and gaps in the private JSON. Check the model and call limits for incomplete batches.",
                err=True,
            )
            raise typer.Exit(code=2)
    except (ValueError, OSError, data_rules.DataRuleError) as exc:
        typer.echo(f"HOLD {exc}", err=True)
        raise typer.Exit(code=1) from exc
