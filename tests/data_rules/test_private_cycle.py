"""A private item through the whole cycle, with every outside service set to fail the test."""

from __future__ import annotations

from datetime import UTC, datetime
from unittest.mock import MagicMock

import pytest
import yaml
from hecate_agent.core import data_rules

from hecate_runner.cti import CTIItem
from hecate_runner.cti.single import SingleItemProvider
from hecate_runner.orchestrator import Orchestrator

REPORT = (
    "The attacker ran rundll32.exe comsvcs.dll MiniDump to dump LSASS memory on Windows "
    "endpoints, then connected to 45.77.12.9 and evil-updates.com to send the file out."
)


def item(label: str) -> CTIItem:
    return CTIItem(
        content=REPORT,
        source="manual",
        received_at=datetime.now(UTC),
        identifier="x",
        title="LSASS dumping",
        source_url="https://report.example/vshell",
        metadata={"processing_track": "deep"},  # has prose, so research may use the web
        data_label=label,
    )


@pytest.fixture
def outside(monkeypatch):
    calls: list[str] = []

    def service(name):
        def called(*_args, **_kwargs):
            calls.append(name)
            return ""

        return called

    monkeypatch.setattr("hecate_agent.api.generate_enrichment_summary", service("enrichment"))
    monkeypatch.setattr("hecate_runner.notifications.notify_threat_intake", service("intake"))
    return calls


def cycle(settings, hecate, label):
    provider = SingleItemProvider(item(label))
    provider.acknowledge = MagicMock()
    orch = Orchestrator(settings=settings, hecate=hecate, cti_provider=provider)
    return orch.run_once(), provider.acknowledge


def test_a_private_item_contacts_no_outside_service(settings, mock_hecate, outside):
    result, _ = cycle(settings, mock_hecate, "private")
    assert result.outcome == "draft_created", result.detail
    assert outside == []
    mock_hecate.source_evidence_with_indicators.assert_not_called()
    assert mock_hecate.research_new.call_args.kwargs["web_search_enabled"] is False


def test_the_same_item_labelled_public_does(settings, mock_hecate, outside):
    """The control for the test above."""
    cycle(settings, mock_hecate, "public")
    assert set(outside) == {"enrichment", "intake"}
    mock_hecate.source_evidence_with_indicators.assert_called_once()
    assert mock_hecate.research_new.call_args.kwargs["web_search_enabled"] is True


@pytest.mark.parametrize(
    ("models", "generated"),
    [
        ({"small": True}, "local"),
        ({"big": False}, "cloud"),
        ({"small": True, "big": False}, "local and cloud"),
    ],
)
def test_the_hunt_pack_shows_where_it_was_made(settings, mock_hecate, models, generated):
    hypothesis = mock_hecate.hypothesis_generator.return_value

    def generate(**_kwargs):
        for model, local in models.items():
            data_rules.current_job().used_model(model, local=local)
        return hypothesis

    mock_hecate.hypothesis_generator.side_effect = generate
    result, _ = cycle(settings, mock_hecate, "private")
    text = result.draft_path.read_text()
    frontmatter = yaml.safe_load(text.split("---\n")[1])
    assert frontmatter["data_label"] == "private"
    assert frontmatter["generated_with"] == generated
    assert frontmatter["generation_models"] == sorted(models)
    assert "- **Data:** private; generated " in text


@pytest.mark.parametrize("stage", ["research_new", "hypothesis_generator", "sigma_generator"])
def test_a_local_model_failure_writes_no_hunt_and_keeps_the_item(settings, mock_hecate, stage):
    """The stage returns normally, as one that swallowed the error would."""
    settings.sigma_generation_enabled = True
    call = getattr(mock_hecate, stage)
    reply = call.return_value

    def fails_quietly(*_args, **_kwargs):
        data_rules.current_job().fail("The local model failed. Nothing was sent to the cloud.")
        return reply

    call.side_effect = fails_quietly
    result, acknowledge = cycle(settings, mock_hecate, "private")
    assert result.outcome == "llm_error"
    assert "Nothing was sent to the cloud" in result.detail
    acknowledge.assert_not_called()
    assert list(settings.hunts_root.rglob("H-*.md")) == []
