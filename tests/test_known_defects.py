"""Strict xfails for the Runner defects in the plan to reach a functional state.

D1 to D13 are in Hecate-Core's tests/test_known_defects.py. Remove a mark with its fix.
"""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock

import pytest
import yaml

from hecate_runner import orchestrator_rules
from hecate_runner.config import Settings
from hecate_runner.cti.base import CTIItem
from hecate_runner.hecate_client import HypothesisResult, SigmaResult
from hecate_runner.hunt_writer import DraftHuntRequest, render_draft
from hecate_runner.orchestrator import Orchestrator


def rule(title: str, image: str, condition: str = "selection", **source: str) -> dict[str, Any]:
    document = {
        "title": title,
        "logsource": {"category": "process_creation", "product": "windows", **source},
        "detection": {"selection": {"Image|endswith": image}, "condition": condition},
    }
    return {
        "logsource_category": "process_creation",
        "title": title,
        "techniques": [],
        "level": "medium",
        "rule_yaml": yaml.safe_dump(document),
    }


def run_cycle(settings: Settings, hecate: MagicMock, rules: list[dict[str, Any]]) -> Any:
    settings.sigma_generation_enabled = True
    hecate.sigma_generator.return_value = SigmaResult(success=True, rules=rules)
    provider = MagicMock()
    provider.next_item.return_value = CTIItem(
        content="A loader ran cmd.exe on Windows hosts.", source="otx", title="Loader"
    )
    return Orchestrator(settings=settings, hecate=hecate, cti_provider=provider).run_once()


def test_an_unconvertible_rule_is_discarded_and_the_rest_are_kept(
    settings: Settings, mock_hecate: MagicMock
) -> None:
    """The case the plan gave for D14. It already works: the review gate converts first."""
    burst = rule("Burst of shells", "\\cmd.exe", "selection | count() > 25")
    result = run_cycle(settings, mock_hecate, [burst, rule("Shell started", "\\cmd.exe")])
    assert result.outcome == "draft_created"
    kept = [path.stem for path in (settings.hecate_workspace / "queries").rglob("*.yml")]
    assert kept == ["process_creation__shell_started"]
    assert "**Burst of shells:**" in result.draft_path.read_text()


@pytest.mark.xfail(
    strict=True,
    raises=AssertionError,
    reason="D14: an error while writing one rule's queries ends the cycle and loses every rule",
)
def test_d14_a_rule_that_cannot_be_written_does_not_lose_the_others(
    settings: Settings, mock_hecate: MagicMock, monkeypatch: pytest.MonkeyPatch
) -> None:
    write = orchestrator_rules.transpile_and_write_native

    def fail_one(path: Path, raw: str, **kwargs: Any) -> Any:
        if "wscript.exe" in raw:
            raise OSError("cannot write this rule")
        return write(path, raw, **kwargs)

    monkeypatch.setattr(orchestrator_rules, "transpile_and_write_native", fail_one)
    rules = [rule("Script host started", "\\wscript.exe"), rule("Shell started", "\\cmd.exe")]
    result = run_cycle(settings, mock_hecate, rules)
    assert result.outcome == "draft_created"
    assert "Shell started" in result.draft_path.read_text()


@pytest.mark.xfail(
    strict=True, raises=AssertionError, reason="D15: the draft omits targets that failed"
)
def test_d15_the_draft_names_targets_that_failed(sample_hypothesis: HypothesisResult) -> None:
    from hecate_agent.api import transpile_sigma_rule

    entry = rule("Renamed shell", "\\cmd.exe")
    document = yaml.safe_load(entry["rule_yaml"])
    # SentinelOne has no mapping for this field; the other targets do.
    document["detection"]["selection"]["OriginalFileName"] = "Cmd.Exe"
    entry["rule_yaml"] = yaml.safe_dump(document)
    failed = [
        r.platform_name for r in transpile_sigma_rule(entry["rule_yaml"]).values() if not r.success
    ]
    if not failed:
        pytest.fail("fixture no longer has a failing target")
    draft = render_draft(
        DraftHuntRequest(
            hunt_id="H-0001",
            generated_at=datetime.now(UTC),
            threat_intel="A loader ran a renamed shell on Windows hosts.",
            hypothesis=sample_hypothesis,
            tactics=["Execution"],
            sigma_rules=[entry],
        )
    )
    assert [name for name in failed if name not in draft] == []
