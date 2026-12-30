"""Extract private, review-only event candidates from local text and Hecate feed items."""

from __future__ import annotations

import json
import os
import re
from contextlib import suppress
from pathlib import Path
from typing import Annotated, Any

import typer
from hecate_agent.core import data_rules
from hecate_agent.core.behavior_extraction import RESPONSE_SCHEMA, extract_behaviors
from hecate_agent.core.llm_provider import create_provider
from hecate_agent.core.llm_router import create_router
from hecate_agent.core.source_extraction import SourceExtractionSession

from hecate_runner.report_input import read_report

_OFFLINE_PROVIDERS = frozenset({"none", "offline", "disabled"})
_LOCAL_PROVIDERS = _OFFLINE_PROVIDERS | {"ollama"}
_OLLAMA_TAG_RE = re.compile(r"^[a-z0-9][a-z0-9._-]*:[a-z0-9][a-z0-9._-]*$")
_CLOUD_MODEL_PREFIXES = (
    "anthropic/",
    "openai/",
    "bedrock/",
    "azure/",
    "vertex_ai/",
    "claude-",
    "gpt-",
    "o1",
    "o3",
    "o4",
    "us.",
    "eu.",
    "ap.",
    "global.",
    "arn:",
)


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


def _is_local_model(model: str) -> bool:
    lowered = model.strip().lower()
    if lowered.startswith("ollama/"):
        return True
    if "/" in lowered or lowered.startswith(_CLOUD_MODEL_PREFIXES):
        return False
    return bool(_OLLAMA_TAG_RE.match(lowered))


def input_label(
    public_by: str, provider: str | None = None, model: str | None = None, local: bool = False
) -> str:
    """The input's label, checked against the model options given on the command line.

    Private input runs on the local model only, so asking for a cloud one is an
    error rather than something to ignore. A local model named here replaces the
    configured one for this run.
    """
    label = data_rules.person_label(public_by)
    name = (provider or "").strip().lower()
    chosen = (model or "").strip()
    on_ollama = local or name in _LOCAL_PROVIDERS
    cloud_model = bool(chosen) and (
        chosen.lower().startswith(_CLOUD_MODEL_PREFIXES)
        if on_ollama
        else not _is_local_model(chosen)
    )
    if local and cloud_model:
        raise typer.BadParameter("--local needs an Ollama model name")
    if (
        label != data_rules.PUBLIC
        and not local
        and (name not in {"", *_LOCAL_PROVIDERS} or cloud_model)
    ):
        raise typer.BadParameter(
            "This input is private, so only the local model may read it. Add --public-by NAME if a "
            "person has confirmed it is public, or remove the provider and model options."
        )
    if chosen and not cloud_model and (local or label != data_rules.PUBLIC):
        os.environ["HECATE_LOCAL_LLM_MODEL"] = re.sub(r"(?i)^ollama/", "", chosen)
    return label


def extraction_session(
    max_calls: int,
    max_tokens: int,
    *,
    provider_name: str | None = None,
    model: str | None = None,
    local_only: bool = False,
) -> SourceExtractionSession:
    """The model the current job's label allows.

    Private input always uses the local model, whatever the settings name. Public
    input uses the model asked for, or the workspace's own.
    """
    name = (provider_name or os.getenv("HECATE_LLM_PROVIDER") or "").strip().lower()
    provider: Any
    if local_only or name in _OFFLINE_PROVIDERS or not data_rules.outside_allowed():
        provider = data_rules.local_model()
    elif provider_name or model:
        if model and not provider_name and _is_local_model(model):
            provider_name, model = "ollama", re.sub(r"(?i)^ollama/", "", model)
        provider = create_provider(
            {k: v for k, v in (("provider", provider_name), ("model", model)) if v}
        )
    else:
        provider = create_router().provider_for(capability="source_extraction")
    if (
        getattr(provider, "provider_name", "ollama") == "ollama"
        and getattr(provider, "response_schema", None) is None
    ):
        provider.response_schema = RESPONSE_SCHEMA
    return SourceExtractionSession(max_calls=max_calls, max_tokens=max_tokens, provider=provider)


def session_call_summary(calls: int, session: SourceExtractionSession | None) -> str:
    if session is None:
        return f"{calls} model calls (replayed)"
    provider = getattr(session, "_provider", None)
    name = str(getattr(provider, "provider_name", "") or "")
    model = str(getattr(provider, "model", "") or getattr(provider, "model_id", "") or "")
    if not name or name == "ollama":
        return f"{calls} local calls"
    label = f"{name}:{model}" if model else name
    return f"{calls} calls ({label})"


def extract_command(
    source: Path,
    output: Path,
    max_calls: int = typer.Option(16, min=1, help="Total call limit across the whole input."),
    max_tokens: int = typer.Option(
        128000, min=1, help="Conservative prompt and generation budget."
    ),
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
        with data_rules.job(input_label(public_by, provider, model, local)):
            session = extraction_session(
                max_calls, max_tokens, provider_name=provider, model=model, local_only=local
            )
            result = analyze(source, session)
        raw = (json.dumps(result, indent=2, ensure_ascii=False) + "\n").encode()
        with os.fdopen(
            os.open(output, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb"
        ) as stream:
            try:
                stream.write(raw)
                stream.flush()
            except BaseException:
                with suppress(OSError):
                    output.unlink(missing_ok=True)
                raise
        counts = result["summary"]
        typer.echo(
            f"{result['status']} | {counts['reported_activity']} reported activities | {counts['reported_purpose']} purposes | {counts['unselected_passages']} unselected passages | {session_call_summary(session.calls, session)}"
        )
        if result["status"] == "incomplete":
            typer.echo(
                "Review issues and gaps in the private JSON. Check provider credentials/availability and call limits for incomplete batches.",
                err=True,
            )
            raise typer.Exit(code=2)
    except typer.Exit:
        raise
    except (ValueError, OSError, RuntimeError) as exc:
        typer.echo(f"HOLD {exc}", err=True)
        raise typer.Exit(code=1) from exc
