"""Compile review-only queries from local intelligence and declared telemetry."""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
from typing import Annotated, Any
from zipfile import ZIP_DEFLATED, ZipFile, ZipInfo

import typer
import yaml
from hecate_agent.core.behavior_composition import Inventory, Observation, compose
from hecate_agent.core.behavior_extraction import verified_events
from pydantic import ValidationError

from hecate_runner.commands.behaviors import analyze_reports, local_session, reports
from hecate_runner.draft_quality import rule_problem


def _unique(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise ValueError("Duplicate JSON key")
    return obj


def _read(path: Path, limit: int) -> dict[str, Any]:
    if path.is_symlink() or not path.is_file() or path.stat().st_size > limit:
        raise ValueError("Expected regular, size-limited JSON input")
    obj = json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=_unique)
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


def _write(output: Path, review: dict[str, Any]) -> None:
    files = {
        "composition.json": _json(review),
        "README.md": "# Private review only\n\nThese hypotheses require field verification, scoped testing and analyst review. No alerting or deployment is authorized. See composition.json for gaps and exclusions. Evidence offsets are zero-based Unicode positions in the report content, with exclusive ends. The source key hashes the original file.\n",
    }
    for rule in review["candidates"]:
        prefix = "hunts/" + rule["id"] + "/"
        files[prefix + "Hunt.md"] = _guide(rule)
        files[prefix + "rule.eql"] = rule["eql"] + "\n"
        if rule["sigma"]:
            problem = rule_problem(rule["sigma"], "rule.yml")
            if problem:
                raise ValueError("Generated Sigma failed validation")
            files[prefix + "rule.yml"] = yaml.safe_dump(
                rule["sigma"], sort_keys=False, allow_unicode=True
            )
    files["manifest.json"] = _json({key: _hash(value) for key, value in files.items()})
    with os.fdopen(os.open(output, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as stream:
        try:
            with ZipFile(stream, "w") as archive:
                for name, content in sorted(files.items()):
                    archive.writestr(ZipInfo(name), content, compress_type=ZIP_DEFLATED)
        except Exception:
            output.unlink(missing_ok=True)
            raise


def compile_command(
    source: Path,
    output: Path,
    telemetry: Annotated[Path, typer.Option(help="Declared telemetry JSON.")],
    behaviors: Annotated[
        Path | None, typer.Option(help="Replay Phase 1 JSON with no model calls.")
    ] = None,
    max_calls: int = typer.Option(16, min=1),
    max_tokens: int = typer.Option(128000, min=1),
) -> None:
    """Compose private EQL and Sigma drafts. Uses local Qwen unless replaying evidence."""
    try:
        if (
            output.suffix != ".zip"
            or output.exists()
            or output.is_symlink()
            or not output.parent.is_dir()
        ):
            raise ValueError("Choose a new .zip file in an existing directory")
        inventory = Inventory.model_validate(_read(telemetry, 1048576))
        texts, duplicates = reports(source)
        calls = 0
        if behaviors is None:
            session = local_session(max_calls, max_tokens)
            doc = analyze_reports(texts, duplicates, session)
            calls = session.calls
        else:
            doc = _read(behaviors, 67108864)
        review = compile_review(texts, doc, inventory)
        _write(output, review)
    except ValidationError as exc:
        typer.echo(
            "HOLD Invalid telemetry mapping. Check required keys, field names and vocabulary.",
            err=True,
        )
        raise typer.Exit(code=1) from exc
    except (OSError, UnicodeError, RecursionError) as exc:
        typer.echo("HOLD Check input format and file access", err=True)
        raise typer.Exit(code=1) from exc
    except ValueError as exc:
        typer.echo(f"HOLD {exc}", err=True)
        raise typer.Exit(code=1) from exc
    counts = review["summary"]
    typer.echo(
        f"{review['status']} | {counts['single_events']} single events | {counts['sequences']} sequences | {counts['composition_gaps']} gaps | {counts['exclusions']} exclusions | {calls} local calls"
    )
    if not review["candidates"]:
        raise typer.Exit(code=2)
