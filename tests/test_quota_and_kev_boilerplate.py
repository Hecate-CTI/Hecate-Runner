"""Regression tests for research quota preservation on LLM outage and CISA KEV boilerplate stripping."""

from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock

from hecate_runner.config import Settings
from hecate_runner.cti import CTIItem
from hecate_runner.cti.base import CTIProvider
from hecate_runner.hecate_client import ResearchResult
from hecate_runner.metrics import LLMUsage
from hecate_runner.orchestrator import Orchestrator
from hecate_runner.orchestrator_grounding import _strip_cti_boilerplate


class _SingleItemProvider(CTIProvider):
    def __init__(self, item: CTIItem) -> None:
        self._item = item

    def next_item(self) -> CTIItem | None:
        item, self._item = self._item, None  # type: ignore[assignment]
        return item

    def acknowledge(self, item: CTIItem) -> None:
        pass


def _make_settings(tmp_path: Path) -> Settings:
    ws = tmp_path / "ws"
    ws.mkdir(parents=True, exist_ok=True)
    (ws / "research").mkdir(exist_ok=True)
    return Settings(
        hecate_workspace=ws,
        cti_queue_dir=tmp_path / "queue",
        research_enabled=True,
        source_evidence_enabled=True,
        max_drafts_per_day=2,
        max_research_runs_per_day=10,
        max_research_attempts_per_day=20,
        min_draft_spacing_hours=0.0,
        environment_md_path=tmp_path / "missing-env.md",
    )


def _kev_item() -> CTIItem:
    return CTIItem(
        source="cisa_kev",
        title="Barracuda ESG OS Command Injection (CVE-2026-151754)",
        source_url="https://nvd.nist.gov/vuln/detail/CVE-2026-151754",
        content=(
            "Title: Barracuda ESG OS Command Injection (CVE-2026-151754)\n"
            "Source: CISA KEV\n\n"
            "Summary:\n"
            "Barracuda Email Security Gateway (ESG) contains an OS command injection vulnerability "
            "allowing an unauthenticated remote attacker to execute arbitrary operating system commands.\n\n"
            "Required Action:\n"
            "Apply mitigations per BOD 26-04. Follow applicable BOD 26-04 guidance for cloud services "
            "or discontinue use of the product if mitigations are unavailable."
        ),
    )


def test_strip_cti_boilerplate_removes_kev_required_action_only() -> None:
    item = _kev_item()
    cleaned = _strip_cti_boilerplate(item.content, item.source)
    assert "OS command injection vulnerability" in cleaned
    assert "cloud services" not in cleaned
    assert "Required Action:" not in cleaned

    # Non-CISA sources are left untouched.
    assert _strip_cti_boilerplate(item.content, "otx") == item.content

    # Subsequent substantive sections after Required Action are preserved.
    with_tail = item.content + "\n\nTechnical Details:\nAttackers abuse /cgi-bin/mail.cgi."
    cleaned_tail = _strip_cti_boilerplate(with_tail, "cisa_kev")
    assert "cloud services" not in cleaned_tail
    assert "Attackers abuse /cgi-bin/mail.cgi." in cleaned_tail


def test_source_evidence_upstream_error_aborts_before_research_and_refunds_slots(
    tmp_path: Path,
) -> None:
    settings = _make_settings(tmp_path)
    item = _kev_item()
    hecate = MagicMock()
    hecate.source_evidence_with_indicators.return_value = (
        SimpleNamespace(
            error="extraction failed: litellm.BadRequestError: AnthropicException - credit balance too low",
            artifacts=[],
            text="",
            chars=0,
            chunks=0,
            dropped=[],
        ),
        [],
    )
    orch = Orchestrator(settings=settings, hecate=hecate, cti_provider=_SingleItemProvider(item))
    orch._lookup_osint = MagicMock(return_value="")  # type: ignore[method-assign]
    result = orch.run_once(dry_run=False)

    assert result.outcome == "llm_error"
    hecate.research_new.assert_not_called()
    hecate.hypothesis_generator.assert_not_called()

    from hecate_runner.state import OrchestratorState

    state = OrchestratorState.load(settings.state_file)
    assert state.drafts_today == 0
    assert state.research_runs_today == 0
    assert state.research_attempts_today == 1


def test_research_zero_llm_calls_aborts_before_hypothesis_and_rolls_back_stub(
    tmp_path: Path,
) -> None:
    settings = _make_settings(tmp_path)
    item = CTIItem(
        source="blog",
        title="Edge Router Command Injection Campaign (CVE-2026-99999)",
        source_url="https://example.org/router-rce",
        metadata={"processing_track": "deep"},
        content=(
            "Attackers exploit CVE-2026-99999, an unauthenticated OS command injection vulnerability in edge routers, "
            "to deploy a persistent reverse shell binary and exfiltrate credentials from local configuration "
            "files. During intrusion response, investigators observed repeated outbound connections to staging "
            "infrastructure followed by lateral movement across internal management interfaces and scheduled "
            "persistence scripts installed under cron directories on compromised appliances."
        ),
    )
    stub_path = settings.hecate_workspace / "research" / "R-1197.md"
    hecate = MagicMock()
    hecate.source_evidence_with_indicators.return_value = (
        SimpleNamespace(error="", artifacts=[], text="", chars=0, chunks=0, dropped=[]),
        [],
    )

    def _fake_research(**_kwargs):
        stub_path.write_text("# R-1197 stub\n")
        return ResearchResult(
            research_id="R-1197",
            recommended_hypothesis="stub",
            describes_behavior=True,
            usage=LLMUsage(llm_calls=0, models=[]),
            web_searches=2,
        )

    hecate.research_new.side_effect = _fake_research
    orch = Orchestrator(settings=settings, hecate=hecate, cti_provider=_SingleItemProvider(item))
    orch._lookup_osint = MagicMock(return_value="")  # type: ignore[method-assign]
    result = orch.run_once(dry_run=False)

    assert result.outcome == "llm_error"
    hecate.hypothesis_generator.assert_not_called()
    assert not stub_path.exists()

    from hecate_runner.state import OrchestratorState

    state = OrchestratorState.load(settings.state_file)
    assert state.drafts_today == 0
    # Web search already spent credits, so research slot remains consumed.
    assert state.research_runs_today == 1
    assert state.research_attempts_today == 1
