"""Anti-pollution safety guards when LLM providers fail or degrade."""

from __future__ import annotations

import json
import os
from datetime import UTC, datetime
from pathlib import Path
from unittest.mock import MagicMock

import pytest

from hecate_runner.config import Settings
from hecate_runner.cti.file_queue import FileQueueProvider
from hecate_runner.dead_letter import list_dead_letters
from hecate_runner.hecate_client import (
    HecateError,
    HypothesisResult,
    SigmaResult,
)
from hecate_runner.integration_health import record_health
from hecate_runner.orchestrator import Orchestrator
from hecate_runner.state import OrchestratorState


def _create_fresh_research(workspace: Path, research_id: str = "R-0001") -> Path:
    path = workspace / "research" / f"{research_id}.md"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("# partial research", encoding="utf-8")
    return path


def test_preflight_blocks_cycle_on_missing_complex_api_key(
    settings: Settings,
    workspace: Path,
    file_queue_with_cti: FileQueueProvider,
    mock_hecate: MagicMock,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    monkeypatch.setenv("HECATE_SERVICE_ISOLATED", "1")
    configured = settings.model_copy(
        update={
            "hecate_llm_provider": "ollama",
            "hecate_llm_model": "qwen3.6:35b-a3b-q4_K_M",
            "hecate_llm_complex_provider": "litellm",
            "hecate_llm_complex_model": "anthropic/claude-sonnet-4-5-20250929",
        }
    )
    orch = Orchestrator(settings=configured, hecate=mock_hecate, cti_provider=file_queue_with_cti)

    result = orch.run_once()

    assert result.outcome == "llm_unhealthy"
    assert "missing ANTHROPIC_API_KEY" in result.detail
    mock_hecate.research_new.assert_not_called()
    mock_hecate.hypothesis_generator.assert_not_called()
    assert OrchestratorState.load(configured.state_file).drafts_today == 0
    assert (workspace / "cti_queue" / "next.txt").exists()


def test_preflight_blocks_on_cached_llm_health_failure_and_clears_when_env_newer(
    settings: Settings,
    workspace: Path,
    file_queue_with_cti: FileQueueProvider,
    mock_hecate: MagicMock,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-ant-set-for-test")
    configured = settings.model_copy(
        update={
            "hecate_llm_provider": "ollama",
            "hecate_llm_complex_provider": "litellm",
            "hecate_llm_complex_model": "anthropic/claude-sonnet-4-5-20250929",
        }
    )
    record_health(workspace, "llm", False, "complex (anthropic): HTTP 401", enabled=True)
    orch = Orchestrator(settings=configured, hecate=mock_hecate, cti_provider=file_queue_with_cti)

    blocked = orch.run_once()
    assert blocked.outcome == "llm_unhealthy"
    mock_hecate.research_new.assert_not_called()

    # Touching .env invalidates the cached failure outside isolated mode so operator fixes apply.
    env_file = workspace / ".env"
    env_file.write_text("ANTHROPIC_API_KEY=rotated\n", encoding="utf-8")
    future = datetime.now(UTC).timestamp() + 10.0
    os.utime(env_file, (future, future))

    unblocked = orch.run_once()
    assert unblocked.outcome == "draft_created"


def test_hypothesis_fallback_aborts_without_draft_or_dlq_and_cleans_new_research(
    settings: Settings,
    workspace: Path,
    file_queue_with_cti: FileQueueProvider,
    mock_hecate: MagicMock,
) -> None:
    research_path = _create_fresh_research(workspace, "R-0001")
    mock_hecate.hypothesis_generator.return_value = HypothesisResult(
        hypothesis="Investigate suspicious activity related to advisory",
        is_threat_report=True,
        fallback=True,
    )
    orch = Orchestrator(settings=settings, hecate=mock_hecate, cti_provider=file_queue_with_cti)

    result = orch.run_once()

    assert result.outcome == "hypothesis_fallback"
    assert result.hunt_id is None
    assert not list((workspace / "hunts").rglob("H-*.md"))
    assert not research_path.exists()
    assert OrchestratorState.load(settings.state_file).drafts_today == 0
    assert (workspace / "cti_queue" / "next.txt").exists()
    assert list_dead_letters(workspace / "cti_queue") == []
    mock_hecate.sigma_generator.assert_not_called()


def test_sigma_auth_failure_rolls_back_draft_and_research_without_publishing(
    settings: Settings,
    workspace: Path,
    file_queue_with_cti: FileQueueProvider,
    mock_hecate: MagicMock,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    research_path = _create_fresh_research(workspace, "R-0001")
    configured = settings.model_copy(
        update={"github_publishing_enabled": True, "misp_publishing_enabled": True}
    )
    mock_hecate.sigma_generator.return_value = SigmaResult(
        success=False,
        error="no log source produced a valid rule",
        rejected=[
            'dns_query: litellm.AuthenticationError: AnthropicException - {"type":"error","error":{"type":"authentication_error","message":"invalid x-api-key"}}'
        ],
    )
    enqueue_gh = MagicMock()
    enqueue_misp = MagicMock()
    notify = MagicMock()
    monkeypatch.setattr("hecate_runner.orchestrator.enqueue_hunt", enqueue_gh)
    monkeypatch.setattr("hecate_runner.orchestrator.enqueue_misp_hunt", enqueue_misp)

    orch = Orchestrator(
        settings=configured, hecate=mock_hecate, cti_provider=file_queue_with_cti, notify=notify
    )
    result = orch.run_once()

    assert result.outcome == "llm_error"
    assert "AuthenticationError" in result.detail
    assert not list((workspace / "hunts").rglob("H-*.md"))
    assert not list((workspace / "queries").glob("*"))
    assert not research_path.exists()
    assert OrchestratorState.load(configured.state_file).drafts_today == 0
    assert (workspace / "cti_queue" / "next.txt").exists()
    assert list_dead_letters(workspace / "cti_queue") == []
    enqueue_gh.assert_not_called()
    enqueue_misp.assert_not_called()
    notify.assert_not_called()
    llm_health = json.loads((workspace / ".hecate" / "integrations" / "llm.json").read_text())
    assert llm_health["healthy"] is False


def test_sigma_circuit_breaker_exception_rolls_back_draft_and_refunds_quota(
    settings: Settings,
    workspace: Path,
    file_queue_with_cti: FileQueueProvider,
    mock_hecate: MagicMock,
) -> None:
    research_path = _create_fresh_research(workspace, "R-0001")
    mock_hecate.sigma_generator.side_effect = HecateError(
        "Circuit breaker is OPEN for LLM provider 'litellm' after 6 consecutive upstream failures."
    )

    orch = Orchestrator(settings=settings, hecate=mock_hecate, cti_provider=file_queue_with_cti)
    result = orch.run_once()

    assert result.outcome == "llm_error"
    assert not list((workspace / "hunts").rglob("H-*.md"))
    assert not research_path.exists()
    assert OrchestratorState.load(settings.state_file).drafts_today == 0
    assert (workspace / "cti_queue" / "next.txt").exists()


def test_non_llm_sigma_rejection_keeps_draft_standing(
    settings: Settings,
    workspace: Path,
    file_queue_with_cti: FileQueueProvider,
    mock_hecate: MagicMock,
) -> None:
    research_path = _create_fresh_research(workspace, "R-0001")
    mock_hecate.sigma_generator.return_value = SigmaResult(
        success=False,
        error="no log source produced a valid rule",
        rejected=["process_creation: unsupported condition syntax"],
    )

    orch = Orchestrator(settings=settings, hecate=mock_hecate, cti_provider=file_queue_with_cti)
    result = orch.run_once()

    assert result.outcome == "draft_created"
    assert result.draft_path is not None and result.draft_path.exists()
    assert research_path.exists()
    assert OrchestratorState.load(settings.state_file).drafts_today == 1
