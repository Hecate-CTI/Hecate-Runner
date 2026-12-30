"""Extract private, review-only event candidates from local text and Hecate feed items."""

from __future__ import annotations

import json
import os
import re
from contextlib import suppress
from pathlib import Path
from typing import Annotated, Any

import typer
from hecate_agent.core.behavior_extraction import RESPONSE_SCHEMA, extract_behaviors
from hecate_agent.core.llm_provider import OllamaProvider, create_provider
from hecate_agent.core.source_extraction import SourceExtractionSession

from hecate_runner.report_input import read_report

MODEL = "qwen2.5:7b-instruct-q4_K_M"
_OFFLINE_PROVIDERS = frozenset({"none", "offline", "disabled"})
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


def local_session(
    max_calls: int, max_tokens: int, *, model: str | None = None
) -> SourceExtractionSession:
    # No inherited cloud credentials, routing or escalation for private inputs.
    provider = OllamaProvider(
        model=model or MODEL,
        response_schema=RESPONSE_SCHEMA,
        base_url="http://127.0.0.1:11434",
        num_ctx=8192,
        think=False,
        timeout_sec=400,
    )
    return SourceExtractionSession(max_calls=max_calls, max_tokens=max_tokens, provider=provider)


def _is_local_model(model: str) -> bool:
    lowered = model.strip().lower()
    if lowered.startswith("ollama/"):
        return True
    if "/" in lowered or lowered.startswith(_CLOUD_MODEL_PREFIXES):
        return False
    return bool(_OLLAMA_TAG_RE.match(lowered))


def _has_configured_provider() -> bool:
    try:
        from hecate_agent.core.workspace import load_workspace_env

        load_workspace_env()
    except Exception:
        pass
    explicit = (os.getenv("HECATE_LLM_PROVIDER") or "").strip().lower()
    if explicit in _OFFLINE_PROVIDERS:
        return False
    if explicit:
        return True
    return any(
        os.getenv(key)
        for key in (
            "ANTHROPIC_API_KEY",
            "OPENAI_API_KEY",
            "AWS_PROFILE",
            "AWS_ACCESS_KEY_ID",
        )
    )


def extraction_session(
    max_calls: int,
    max_tokens: int,
    *,
    provider_name: str | None = None,
    model: str | None = None,
    local_only: bool = False,
) -> SourceExtractionSession:
    """Use the workspace-configured LLM (e.g. Claude Sonnet), falling back to local Ollama."""
    normalized_provider = (provider_name or "").strip().lower()
    clean_model = (
        model.removeprefix("ollama/") if model and model.lower().startswith("ollama/") else model
    )
    if local_only or normalized_provider in _OFFLINE_PROVIDERS:
        return local_session(max_calls, max_tokens, model=clean_model)
    if provider_name:
        cfg = {k: v for k, v in (("provider", provider_name), ("model", model)) if v}
        provider: Any = create_provider(cfg)
    elif model:
        if _is_local_model(model) or not _has_configured_provider():
            return local_session(max_calls, max_tokens, model=clean_model)
        provider = create_provider({"model": model})
    elif _has_configured_provider():
        provider = create_provider()
    else:
        return local_session(max_calls, max_tokens)
    if (
        getattr(provider, "provider_name", "") == "ollama"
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
) -> None:
    """Extract reviewable behaviors using the configured LLM (or local Ollama via --local). Output contains source quotes."""
    try:
        if output.suffix != ".json" or output.exists() or output.is_symlink():
            raise ValueError("Choose a new .json output path")
        if not output.parent.is_dir():
            raise ValueError("Output directory does not exist")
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
