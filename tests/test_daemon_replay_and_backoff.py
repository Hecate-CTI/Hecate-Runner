"""Tests for daemon continuous replay summary accuracy and LLM error exponential backoff."""

from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest
import typer
from rich.console import Console

from hecate_runner.commands.daemon import _execute_replay_job, _llm_error_backoff_sec, daemon


@pytest.mark.parametrize(
    ("interval", "consecutive", "expected"),
    [
        (60, 1, 900),
        (60, 2, 1800),
        (60, 3, 3600),
        (60, 4, 3600),
        (60, 10, 3600),
        (7200, 1, 7200),
    ],
)
def test_llm_error_backoff_sec_scales_and_caps(
    interval: int, consecutive: int, expected: int
) -> None:
    assert _llm_error_backoff_sec(interval, consecutive) == expected


def test_execute_replay_job_separates_failures_from_not_assessed(tmp_path: Path) -> None:
    settings = SimpleNamespace(hecate_workspace=str(tmp_path))
    console = Console(record=True, width=160)
    outcomes = [
        {"passed_rules": 2, "failed_rules": 0, "error_rules": 0, "not_assessed_rules": 0},
        {"passed_rules": 0, "failed_rules": 0, "error_rules": 0, "not_assessed_rules": 2},
        {"passed_rules": 0, "failed_rules": 0, "error_rules": 0, "not_assessed_rules": 3},
        {"passed_rules": 1, "failed_rules": 1, "error_rules": 0, "not_assessed_rules": 0},
    ]

    with (
        patch("hecate_runner.commands.daemon.acquire_work_lock", return_value=MagicMock()),
        patch(
            "hecate_runner.purple_team.run_continuous_replay_sweep",
            return_value=outcomes,
        ),
    ):
        _execute_replay_job(settings, console)  # type: ignore[arg-type]

    text = console.export_text()
    assert "4 hunts (1 with failures/errors, 2 not assessed)" in text
    assert "tuning suggestions" not in text.lower()


def test_daemon_exponential_backoff_and_reset_on_recovery(tmp_path: Path) -> None:
    settings = SimpleNamespace(
        hecate_workspace=str(tmp_path),
        cti_provider="mock",
        daemon_interval_sec=60,
        auto_hunt_execution_enabled=False,
        auto_hunt_sweep_interval_sec=3600,
        purple_team_continuous_replay_interval_sec=0,
        research_reuse_enabled=False,
        research_reuse_max_age_days=7,
    )
    outcomes = [
        SimpleNamespace(outcome="llm_error", detail="503", hunt_id=None),
        SimpleNamespace(outcome="llm_error", detail="503", hunt_id=None),
        SimpleNamespace(outcome="llm_error", detail="503", hunt_id=None),
        SimpleNamespace(outcome="empty", detail="", hunt_id=None),
        SimpleNamespace(outcome="llm_error", detail="503", hunt_id=None),
        SimpleNamespace(outcome="empty", detail="", hunt_id=None),
    ]
    orch = MagicMock()
    orch.run_once.side_effect = outcomes
    waits: list[float] = []

    def fake_wait(self: object, timeout: float | None = None) -> bool:
        if timeout is not None:
            waits.append(timeout)
        return False

    with (
        patch("hecate_runner.commands.daemon._get_settings", return_value=settings),
        patch("hecate_runner.commands.daemon._get_configure_logging", return_value=lambda _s: None),
        patch(
            "hecate_runner.commands.daemon._get_build_default_orchestrator",
            return_value=lambda _s, **_kw: orch,
        ),
        patch("hecate_runner.commands.daemon._print_result"),
        patch("hecate_runner.integration_checks.start_health_refresh"),
        patch("hecate_runner.integration_checks.reset_llm_startup_probe"),
        patch("hecate_runner.cti.get_provider", return_value=MagicMock()),
        patch("threading.Event.wait", autospec=True, side_effect=fake_wait),
        pytest.raises(typer.Exit) as exc,
    ):
        daemon(interval=60, max_cycles=6, dry_run=True, force=False, sweeps=False)

    assert exc.value.exit_code == 0
    assert waits == [900.0, 1800.0, 3600.0, 60.0, 900.0]
