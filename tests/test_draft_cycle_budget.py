"""Production draft defaults bias toward basic research and tighter stage budgets."""

from __future__ import annotations

from unittest.mock import MagicMock

from hecate_runner.config import Settings
from hecate_runner.orchestrator import Orchestrator


def test_research_depth_forced_basic_when_activation_gated(settings: Settings) -> None:
    settings.research_depth = "advanced"
    orch = Orchestrator(settings=settings, hecate=MagicMock(), cti_provider=MagicMock())
    assert orch._research_depth_for_cycle(activation_gated=True) == "basic"
    assert orch._research_depth_for_cycle(activation_gated=False) == "advanced"


def test_research_depth_respects_basic_default(settings: Settings) -> None:
    orch = Orchestrator(settings=settings, hecate=MagicMock(), cti_provider=MagicMock())
    assert settings.research_depth == "basic"
    assert orch._research_depth_for_cycle(activation_gated=False) == "basic"
