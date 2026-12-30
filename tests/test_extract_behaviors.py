"""The CLI is local, bounded and review-only. Use no external services in CI."""

import json
from unittest.mock import MagicMock

import pytest
from hecate_agent.core.llm_provider import LLMResponse
from typer.testing import CliRunner

from hecate_runner.cli import app
from hecate_runner.commands import behaviors


@pytest.fixture
def provider(monkeypatch):
    factory = MagicMock()
    factory.return_value = MagicMock(spec=["complete", "model"], model="test")
    monkeypatch.setattr(behaviors.data_rules, "local_model", factory)
    result = {
        "events": [
            {
                "id": 1,
                "subject": "The app",
                "action": "exported",
                "object": "the directory",
                "platform": "",
                "family": "cloud",
            }
        ]
    }
    factory.return_value.complete.return_value = LLMResponse(
        json.dumps(result), 10, 20, "test", 1, 0
    )
    return factory


def test_local_review_json_supports_txt_and_feed_input(tmp_path, provider):
    reports = tmp_path / "sources"
    reports.mkdir()
    text = "The app exported the directory."
    (reports / "a.txt").write_text(text)
    item = json.dumps({"content": text, "private_metadata": "do-not-transmit"})
    (reports / "b.json").write_text(item)
    (reports / "c.json").write_text(item)
    out = tmp_path / "private.json"
    result = CliRunner().invoke(app, ["extract-behaviors", str(reports), str(out)])
    assert result.exit_code == 0, result.output
    doc = json.loads(out.read_text())
    assert doc["status"] == "review" and doc["summary"]["reported_activity"] == 2
    assert doc["summary"]["duplicates"] == 1 and doc["model_usage"]["model_calls"] == 2
    assert out.stat().st_mode & 0o777 == 0o600
    provider.assert_called_once_with()  # the local model configured for private data
    assert "do-not-transmit" not in str(provider.return_value.complete.call_args_list)
    assert "do-not-transmit" not in out.read_text()
    assert text not in result.output


def test_call_budget_is_shared_across_inputs(tmp_path, provider):
    for i in range(3):
        (tmp_path / f"{i}.txt").write_text(f"The app exported the directory. Label {i}")
    target = tmp_path / "out.json"
    r = CliRunner().invoke(
        app, ["extract-behaviors", str(tmp_path), str(target), "--max-calls", "1"]
    )
    assert r.exit_code == 2
    doc = json.loads(target.read_text())
    assert doc["status"] == "incomplete" and doc["model_usage"]["budget_exhausted"]
    assert provider.return_value.complete.call_count == 1
    assert len(doc["sources"]) == 3


def test_error_does_not_disclose_source_or_overwrite_existing(tmp_path, provider):
    provider.return_value.complete.side_effect = RuntimeError("sensitive diagnostic")
    src = tmp_path / "input.txt"
    src.write_text("The app exported the directory.")
    out = tmp_path / "output.json"
    args = ["extract-behaviors", str(src), str(out)]
    result = CliRunner().invoke(app, args)
    assert result.exit_code == 2
    assert "sensitive diagnostic" not in result.output + out.read_text()
    assert "provider_error" in out.read_text()
    original = out.read_bytes()
    assert CliRunner().invoke(app, args).exit_code == 1
    assert out.read_bytes() == original and provider.return_value.complete.call_count == 1


def test_invalid_feed_is_rejected_before_inference(tmp_path, provider):
    src = tmp_path / "input.json"
    src.write_text('{"content": 12}')
    output = tmp_path / "out.json"
    assert CliRunner().invoke(app, ["extract-behaviors", str(src), str(output)]).exit_code == 1
    assert not output.exists()
    provider.return_value.complete.assert_not_called()


def test_configured_provider_is_used_and_local_flag_overrides(tmp_path, provider, monkeypatch):
    cloud = MagicMock(
        spec=["complete", "model", "provider_name"],
        model="anthropic/claude-sonnet-5-5",
        provider_name="litellm",
    )
    cloud.complete.return_value = LLMResponse(
        json.dumps(
            {
                "events": [
                    {
                        "id": 1,
                        "subject": "The app",
                        "action": "exported",
                        "object": "the directory",
                        "platform": "",
                        "family": "cloud",
                    }
                ]
            }
        ),
        10,
        20,
        "anthropic/claude-sonnet-5-5",
        1,
        0.001,
    )
    create = MagicMock(return_value=cloud)
    monkeypatch.setattr(
        behaviors, "create_router", lambda: MagicMock(provider_for=lambda **_: create())
    )
    monkeypatch.setenv("HECATE_LLM_PROVIDER", "litellm")
    monkeypatch.setenv("HECATE_LLM_MODEL", "anthropic/claude-sonnet-5-5")

    src = tmp_path / "report.txt"
    src.write_text("The app exported the directory.")
    out_cloud = tmp_path / "cloud.json"
    res = CliRunner().invoke(
        app, ["extract-behaviors", str(src), str(out_cloud), "--public-by", "Reviewer"]
    )
    assert res.exit_code == 0, res.output
    assert "litellm:anthropic/claude-sonnet-5-5" in res.output
    create.assert_called_once()
    provider.assert_not_called()

    out_local = tmp_path / "local.json"
    res_local = CliRunner().invoke(
        app, ["extract-behaviors", "--local", str(src), str(out_local), "--public-by", "Reviewer"]
    )
    assert res_local.exit_code == 0, res_local.output
    assert "local calls" in res_local.output
    provider.assert_called_once()
