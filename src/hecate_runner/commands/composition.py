"""Compile review-only queries from local intelligence and declared telemetry."""

from __future__ import annotations

import hashlib
import json
import os
import stat
from pathlib import Path
from typing import Annotated, Any

import typer
import yaml
from hecate_agent.core import data_rules
from hecate_agent.core.behavior_composition import Inventory, Observation, compose
from hecate_agent.core.behavior_extraction import verified_events
from pydantic import ValidationError

from hecate_runner.commands.behaviors import (
    analyze_reports,
    extraction_session,
    input_label,
    reports,
    session_call_summary,
)
from hecate_runner.draft_quality import rule_problem
from hecate_runner.pack_generation import review_archive, save_review


def _unique(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise ValueError("Duplicate JSON key")
    return obj


def _read(path: Path, limit: int) -> dict[str, Any]:
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        raise ValueError("Expected regular, size-limited JSON input") from exc
    with os.fdopen(fd, "rb") as stream:
        if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
            raise ValueError("Expected regular, size-limited JSON input")
        raw = stream.read(limit + 1)
    if len(raw) > limit:
        raise ValueError("Expected regular, size-limited JSON input")
    obj = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique)
    if not isinstance(obj, dict):
        raise ValueError("Expected a JSON object")
    return obj


def _json(data: Any) -> str:
    return json.dumps(data, indent=2, sort_keys=True, ensure_ascii=False) + "\n"


def _hash(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()


def compile_review(
    texts: dict[str, str], doc: dict[str, Any], inventory: Inventory
) -> dict[str, Any]:
    sources = doc.get("sources")
    if (
        doc.get("schema") != "hecate.behaviors.v1"
        or not isinstance(sources, dict)
        or not texts
        or texts.keys() != sources.keys()
    ):
        raise ValueError("Check extraction schema and original source files")
    observations: list[Observation] = []
    excluded: list[dict[str, Any]] = []
    for sha, text in sorted(texts.items()):
        record = sources[sha]
        if not isinstance(record, dict):
            raise ValueError("Invalid extraction record")
        observations.extend(Observation(sha, e) for e in verified_events(text, record))
        excluded.extend({"source": sha, **gap} for gap in record["gaps"])
    if doc.get("status") != ("review" if observations else "no_candidates"):
        raise ValueError("Incomplete extraction or inconsistent status")
    result = compose(observations, inventory)
    rules = result["candidates"]
    sequences = sum(bool(r["join_fields"]) for r in rules)
    return {
        "schema": "hecate.composition.v1",
        "status": "review" if rules else "no_candidates",
        "environment": inventory.environment,
        "telemetry_sha256": _hash(_json(inventory.model_dump())),
        "sources": {k: _hash(v) for k, v in sorted(texts.items())},
        "summary": {
            "activities_and_purposes": len(observations),
            "single_events": len(rules) - sequences,
            "sequences": sequences,
            "composition_gaps": len(result["gaps"]),
            "exclusions": len(excluded),
        },
        "exclusions": excluded,
        **result,
    }


def _guide(rule: dict[str, Any]) -> str:
    lines = [
        "# " + rule["title"],
        "",
        rule["hypothesis"],
        "",
        "## Before running",
        "",
        f"Restrict the search externally to an approved time range and specific {rule['scope_field']} values. Verify exact casing, field types and data coverage.",
        "",
        "Required fields include " + ", ".join(rule["fields"]) + ".",
        *rule["assumptions"],
        "",
    ]
    if rule["join_fields"]:
        lines.append(
            f"Check that @timestamp is event time. The reported order assumes stable, nonempty {', '.join(rule['join_fields'])} across both events within {rule['maxspan_seconds']} seconds. Investigate clock skew, tied timestamps, shared accounts and late events. The two operations may be unrelated."
        )
    else:
        lines.append(
            "This tests one action independently. A match alone cannot establish a chain or intent."
        )
    lines.extend(
        [
            "",
            "## Analyst review",
            "",
            "Compare matches with approved changes and scheduled activity. Verify actor, target and outcome in the original event. A confirmed authorized workflow explains the match. Missing coverage makes a negative result inconclusive.",
            "",
            "## Evidence",
            "",
        ]
    )
    for group in rule["evidence"]:
        lines.append(
            "- "
            + " → ".join(
                f"{ref['source']} passage {ref['passage_id']} [{ref['start']}, {ref['end']})"
                for ref in group
            )
        )
    return "\n".join(lines) + "\n"


def write_review(output: Path, review: dict[str, Any]) -> None:
    files = {
        "composition.json": _json(review),
        "README.md": "# Private review only\n\nThese hypotheses require field verification, scoped testing and analyst review. No alerting or deployment is authorized. See composition.json for gaps and exclusions. Evidence offsets are zero-based Unicode positions in the report content, with exclusive ends. The source key hashes the original input file for batch builds or the supplied report content for intake drafts.\n",
    }
    for rule in review["candidates"]:
        prefix = "hunts/" + rule["id"] + "/"
        files[prefix + "Hunt.md"] = _guide(rule)
        files[prefix + "rule.eql"] = rule["eql"] + "\n"
        if rule["sigma"]:
            # Core converted it with the fields of the telemetry inventory.
            problem = rule_problem(rule["sigma"], "rule.yml", check_translation=False)
            if problem:
                raise ValueError("Generated Sigma failed validation")
            files[prefix + "rule.yml"] = yaml.safe_dump(
                rule["sigma"], sort_keys=False, allow_unicode=True
            )
    save_review(output, review_archive({name: content.encode() for name, content in files.items()}))


def load_inventory(path: Path) -> Inventory:
    return Inventory.model_validate(_read(path, 1048576))


def draft_review(
    text: str,
    inventory_path: Path,
    max_calls: int,
    max_tokens: int,
    *,
    provider_name: str | None = None,
    model: str | None = None,
    local_only: bool = False,
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Use the same extraction and verification as a single-report pack."""
    inventory = load_inventory(inventory_path)
    if len(text.encode()) > 1048576:
        raise ValueError("Report exceeds the input limit")
    sha = "sha256:" + _hash(text)
    texts = {sha: text}
    doc = analyze_reports(
        texts,
        0,
        extraction_session(
            max_calls, max_tokens, provider_name=provider_name, model=model, local_only=local_only
        ),
    )
    return compile_review(texts, doc, inventory), doc["sources"][sha]["usage"]


def compile_command(
    source: Path,
    output: Path,
    telemetry: Annotated[Path, typer.Option(help="Declared telemetry JSON.")],
    behaviors: Annotated[
        Path | None, typer.Option(help="Replay Phase 1 JSON with no model calls.")
    ] = None,
    max_calls: int = typer.Option(16, min=1),
    max_tokens: int = typer.Option(128000, min=1),
    lab: Annotated[
        bool, typer.Option(help="Replay generated controls in isolated Elastic.")
    ] = False,
    provider: Annotated[
        str | None,
        typer.Option(
            help="Override LLM provider (e.g. litellm, bedrock, ollama, openai; use anthropic/<model> via litellm)."
        ),
    ] = None,
    model: Annotated[
        str | None,
        typer.Option(help="Override LLM model (e.g. anthropic/claude-sonnet-5-5)."),
    ] = None,
    local: Annotated[
        bool,
        typer.Option("--local", help="Force local Ollama loopback with no cloud credentials."),
    ] = False,
    public_by: Annotated[
        str,
        typer.Option("--public-by", metavar="NAME", help="Your name, to label the source public."),
    ] = "",
) -> None:
    """Compose EQL and Sigma drafts. Private input, the default, uses the local model only."""
    try:
        if (
            output.suffix != ".zip"
            or output.exists()
            or output.is_symlink()
            or not output.parent.is_dir()
        ):
            raise ValueError("Choose a new .zip file in an existing directory")
        inventory = load_inventory(telemetry)
        texts, duplicates = reports(source)
        calls = 0
        session = None
        if behaviors is None:
            with data_rules.job(input_label(public_by, provider, model, local)):
                session = extraction_session(
                    max_calls, max_tokens, provider_name=provider, model=model, local_only=local
                )
                doc = analyze_reports(texts, duplicates, session)
            calls = session.calls
        else:
            doc = _read(behaviors, 67108864)
        review = compile_review(texts, doc, inventory)
        if lab and review["candidates"]:
            from hecate_runner.pack_lab import replay_composed

            try:
                review["lab"] = replay_composed(review["candidates"])
            except RuntimeError as exc:
                typer.echo(
                    "HOLD Local validation failed. Check Docker and the pinned Elastic image.",
                    err=True,
                )
                raise typer.Exit(code=1) from exc
            typer.echo(
                "Synthetic Elastic controls passed. Independent validation and release pending."
            )
        write_review(output, review)
    except ValidationError as exc:
        typer.echo(
            "HOLD Invalid telemetry mapping. Check required keys, field names and vocabulary.",
            err=True,
        )
        raise typer.Exit(code=1) from exc
    except RuntimeError as exc:
        typer.echo(f"HOLD {exc}", err=True)
        raise typer.Exit(code=1) from exc
    except (OSError, UnicodeError, RecursionError) as exc:
        typer.echo("HOLD Check input format and file access", err=True)
        raise typer.Exit(code=1) from exc
    except ValueError as exc:
        typer.echo(f"HOLD {exc}", err=True)
        raise typer.Exit(code=1) from exc
    counts = review["summary"]
    typer.echo(
        f"{review['status']} | {counts['single_events']} single events | {counts['sequences']} sequences | {counts['composition_gaps']} gaps | {counts['exclusions']} exclusions | {session_call_summary(calls, session)}"
    )
    if not review["candidates"]:
        raise typer.Exit(code=2)
