"""Checks for private staging, scope, and accurate structured metadata."""

from datetime import UTC, datetime

import pytest
import yaml
from hecate_agent.core import attack_matrix

from hecate_runner.draft_quality import (
    InvalidDraftError,
    current_techniques,
    enrich_header,
    frontmatter_techniques,
    rule_problem,
    validate_markdown,
)
from hecate_runner.hunt_writer import DraftHuntRequest, write_draft
from hecate_runner.native_queries import transpile_and_write_native
from hecate_runner.sigma_review_gate import discard_rejected_rules


def test_current_stix_is_authoritative(monkeypatch):
    monkeypatch.setattr(attack_matrix, "is_using_stix", lambda: True)
    monkeypatch.setattr(attack_matrix, "get_technique", lambda tag: {} if tag == "T1190" else None)
    assert current_techniques(["t1190", "T1190", "t9999", "T1562.001", "T1190?"]) == ["T1190"]


def test_fallback_never_adds_impairment_or_legacy_ids(monkeypatch):
    monkeypatch.setattr(attack_matrix, "is_using_stix", lambda: False)
    assert current_techniques(["T1562", "t1562.013", "T1093", "T1190"]) == ["T1190"]


def test_multiline_update_targets_top_level_only():
    before = '---\ntitle: "prior --- evidence"\ntechniques:\n- T1190\nnested:\n  techniques: [T1562]\n---\ntechniques: [T1562.001]\n'
    assert frontmatter_techniques(before) == {"T1190"}
    after = enrich_header(before, ["T1071.001", "T1190"], "2026-12-01")
    assert after.endswith("nested:\n  techniques: [T1562]\n---\ntechniques: [T1562.001]\n")
    assert frontmatter_techniques(after) == {"T1190", "T1071.001"}
    with pytest.raises(ValueError):
        enrich_header("---\ntechniques: []\ntechniques: []\n---\n", [], "2026-12-01")


def test_unscoped_draft_cannot_be_saved(tmp_path, sample_hypothesis):
    sample_hypothesis.observables = []
    req = DraftHuntRequest(
        hunt_id="H-0333",
        generated_at=datetime.now(UTC),
        threat_intel="A report",
        hypothesis=sample_hypothesis,
        platforms=["Unknown", " "],
    )
    with pytest.raises(InvalidDraftError, match="No platform"):
        write_draft(req, tmp_path)
    with pytest.raises(InvalidDraftError):
        validate_markdown(req.hunt_id, "invalid")
    assert not list(tmp_path.iterdir())


def test_direct_write_drops_revoked_metadata_and_preserves_citation(tmp_path, sample_hypothesis):
    sample_hypothesis.techniques = ["T1562", "T1059", "T1562.001"]
    req = DraftHuntRequest(
        hunt_id="H-0333",
        generated_at=datetime.now(UTC),
        threat_intel="Windows report originally tagged T1562.001",
        hypothesis=sample_hypothesis,
        tactics=["Execution"],
    )
    text = write_draft(req, tmp_path).read_text()
    head, body = text[4:].split("\n---\n", 1)
    assert yaml.safe_load(head)["techniques"] == ["T1059"]
    assert "T1562.001" in body


def test_unsupported_aggregation_never_promoted_or_written(tmp_path):
    out = tmp_path / "staging"
    out.mkdir()
    proposal = out / "aggregate.yml"
    raw = """title: Aggregate login
logsource: {category: authentication}
detection:
  selection: {LogonType: 10}
  condition: selection | count(TargetUserName) by IpAddress > 3
"""
    proposal.write_text(raw)
    proposal.with_suffix(".spl").write_text("stale")
    kept, held = discard_rejected_rules(
        [{"rule_yaml": raw, "path": str(proposal)}],
        workspace=tmp_path,
        out_dir=out,
        hunt_id="H-0033",
    )
    assert not kept and held and not list(out.iterdir())
    assert len(list((tmp_path / ".hecate/rejected-rules/H-0033").glob("*.json"))) == 1
    with pytest.raises(ValueError):
        transpile_and_write_native(proposal, raw, workspace=tmp_path)
    assert not list(out.iterdir())


def test_requires_translation_and_valid_tags(monkeypatch):
    doc = {
        "title": "Fixture",
        "logsource": {"category": "process_creation", "product": "windows"},
        "detection": {"selection": {"Image": "fixture.exe"}, "condition": "selection"},
    }
    monkeypatch.setattr("hecate_agent.api.transpile_sigma_rule", lambda raw: {})
    assert "translation" in rule_problem(doc, "test.yml")
    assert "retired" in rule_problem({**doc, "tags": ["attack.t1562.001"]}, "test.yml")
