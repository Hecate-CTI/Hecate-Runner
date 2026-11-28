"""Tests for hecate-runner demo command."""

from __future__ import annotations

from typer.testing import CliRunner

from hecate_runner.cli import app
from hecate_runner.demo import run_demo


def test_run_demo_executes_cleanly() -> None:
    """Ensure run_demo executes an end-to-end fixture cycle without error."""
    exit_code, draft_path = run_demo(keep=False)
    assert exit_code == 0
    assert draft_path is not None
    assert draft_path.name == "H-0001.md"


def test_cli_demo_command() -> None:
    """Ensure `hecate-runner demo` CLI command executes and reports success."""
    runner = CliRunner()
    result = runner.invoke(app, ["demo"])
    assert result.exit_code == 0
    assert "Hecate Runner — Zero-Config Demonstration" in result.stdout
    assert "Hunt ID" in result.stdout
    assert "H-0001" in result.stdout
