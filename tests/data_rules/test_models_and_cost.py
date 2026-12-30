"""Which model Runner uses for each label, and what happens at the cost cap. Models are faked."""

from __future__ import annotations

import subprocess
import sys

import pytest
from hecate_agent.core import data_rules, run_cost

from hecate_runner.commands import behaviors
from tests.data_rules.test_private_cycle import cycle


@pytest.fixture
def models(monkeypatch, tmp_path):
    monkeypatch.setenv("HECATE_WORKSPACE", str(tmp_path))
    monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-ant-test-not-real")
    monkeypatch.setenv("HECATE_LOCAL_LLM_BASE_URL", "http://127.0.0.1:11434")


def test_private_reports_use_the_configured_local_model(models, monkeypatch):
    monkeypatch.setenv("HECATE_LOCAL_LLM_MODEL", "chosen-by-a-person")
    with data_rules.job("private"):
        provider = behaviors.extraction_session(4, 9000)._provider
    assert (provider.provider_name, provider.model) == ("ollama", "chosen-by-a-person")
    assert provider.response_schema == behaviors.RESPONSE_SCHEMA


def test_public_reports_use_sonnet(models):
    with data_rules.job("public"):
        provider = behaviors.extraction_session(4, 9000)._provider
    assert (provider.provider_name, provider.model) == ("anthropic", "claude-sonnet-5-6")


def test_a_private_report_without_a_local_model_stops(models, monkeypatch):
    monkeypatch.delenv("HECATE_LOCAL_LLM_MODEL", raising=False)
    with pytest.raises(data_rules.LocalModelError), data_rules.job("private"):
        behaviors.extraction_session(4, 9000)


def test_no_model_name_is_hardcoded():
    from pathlib import Path

    source = Path(behaviors.__file__).parent.parent
    found = [
        p.name for p in source.rglob("*.py") if "qwen" in p.read_text(encoding="utf-8").lower()
    ]
    assert found in ([], ["config.py"])  # a comment there explains an old default


def test_a_run_over_its_cost_cap_is_parked_not_paid_for_again(settings, mock_hecate, outside):
    reply = mock_hecate.hypothesis_generator.return_value

    def over(*_args, **_kwargs):
        data_rules.current_job().fail("over the $2.00 cap", "CostCapError")
        return reply

    mock_hecate.hypothesis_generator.side_effect = over
    result, acknowledge = cycle(settings, mock_hecate, "public")
    assert result.outcome == "parked_cost_cap"
    assert "over the $2.00 cap" in result.detail
    acknowledge.assert_called_once()
    assert list(settings.hunts_root.rglob("H-*.md")) == []


def test_worker_processes_charge_the_same_run(tmp_path):
    from hecate_runner.hecate_client import sanitize_worker_env, worker_run_env

    with data_rules.job("public") as job:
        env = sanitize_worker_env({**worker_run_env(), "HECATE_WORKSPACE": str(tmp_path)})
        code = "from hecate_agent.core import data_rules as d\nwith d.job('public') as j: print(j.run_id)"
        import os

        done = subprocess.run(
            [sys.executable, "-c", code],
            env={**os.environ, **env},
            capture_output=True,
            text=True,
            check=True,
            timeout=60,
        )
        assert done.stdout.strip() == job.run_id


def test_the_cost_cap_setting_reaches_workers():
    from hecate_runner.hecate_client import sanitize_worker_env

    kept = sanitize_worker_env({"HECATE_RUN_COST_CAP_USD": "1.5", "HECATE_CLAUDE_EFFORT": "low"})
    assert kept == {"HECATE_RUN_COST_CAP_USD": "1.5", "HECATE_CLAUDE_EFFORT": "low"}


def test_the_run_cost_is_reported(settings, mock_hecate, outside, caplog, monkeypatch, tmp_path):
    monkeypatch.setenv("HECATE_WORKSPACE", str(tmp_path))
    reply = mock_hecate.hypothesis_generator.return_value

    def paid(*_args, **_kwargs):
        job = data_rules.current_job()
        job.used_model("claude-sonnet-5-6", local=False)
        run_cost.settle(run_cost.reserve(job.run_id, 0.2), 0.0431)
        return reply

    mock_hecate.hypothesis_generator.side_effect = paid
    with caplog.at_level("INFO"):
        cycle(settings, mock_hecate, "public")
    assert "$0.0431 of the $2.00 cap" in caplog.text


COMMANDS = {
    "extract-behaviors": ["extract-behaviors", "{src}", "{out}.json"],
    "compile-hunts": ["compile-hunts", "{src}", "{out}.zip", "--telemetry", "{inventory}"],
    "generate-pack": ["generate-pack", "{src}", "{out}.zip", "--telemetry", "{inventory}"],
    "draft": ["draft", "--file", "{src}"],
}
CLOUD = (["--provider", "litellm"], ["--model", "anthropic/claude-sonnet-5-6"])


@pytest.mark.parametrize("command", COMMANDS)
@pytest.mark.parametrize("cloud", CLOUD, ids=["provider", "model"])
def test_a_cloud_model_for_unlabelled_input_is_refused_before_any_call(
    models, monkeypatch, tmp_path, command, cloud
):
    from pathlib import Path

    from typer.testing import CliRunner

    from hecate_runner import cli

    def forbidden(*_args, **_kwargs):
        raise AssertionError("no model or draft may start")

    monkeypatch.setattr(behaviors, "extraction_session", forbidden)
    monkeypatch.setattr("hecate_runner.commands.composition.extraction_session", forbidden)
    monkeypatch.setattr(cli, "build_orchestrator_for_item", forbidden)
    source = tmp_path / "report.txt"
    source.write_text("The app exported the directory.")
    names = {
        "src": source,
        "out": tmp_path / "out",
        "inventory": Path(__file__).parents[2] / "examples/composition/telemetry.json",
    }
    args = [part.format(**names) for part in COMMANDS[command]]
    result = CliRunner().invoke(cli.app, [*args, *cloud])
    assert result.exit_code == 2, result.output
    assert "private" in result.output


def test_a_local_model_named_on_the_command_line_is_the_one_used(models, monkeypatch):
    monkeypatch.setenv("HECATE_LOCAL_LLM_MODEL", "configured:1b")
    label = behaviors.input_label("", None, "ollama/other:2b", local=True)
    with data_rules.job(label):
        provider = behaviors.extraction_session(4, 9000, local_only=True)._provider
    assert (label, provider.model) == ("private", "other:2b")
