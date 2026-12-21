"""Tests for BAS validation in promotion policy evaluation."""

from __future__ import annotations

from pathlib import Path

import pytest
import yaml

from hecate_runner.promotion_policy import evaluate_promotion


def _setup_test_workspace(tmp_path: Path, bas_verified: bool, bas_status: str) -> Path:
    workspace = tmp_path / "workspace"
    workspace.mkdir(parents=True)
    hunts_dir = workspace / "hunts" / "2026" / "Q4"
    hunts_dir.mkdir(parents=True)
    queries_dir = workspace / "queries" / "H-0010"
    queries_dir.mkdir(parents=True)

    # Policy with bas_failed: review
    policy_content = {
        "version": 1,
        "target_visibility": "private",
        "publisher_login": "hecate-publisher[bot]",
        "auto_merge": {"enabled": True, "merge_method": "squash"},
        "review": {
            "minimum_approvals": 1,
            "allowed_associations": ["OWNER", "MEMBER"],
        },
        "risk": {
            "missing_cti": "review",
            "missing_research": "review",
            "missing_sigma": "review",
            "incomplete_metadata": "review",
            "low_confidence_source": "review",
            "unsupported_claims": "review",
            "tlp_amber": "review",
            "unknown_tlp": "allow_private",
            "bas_failed": "review",
        },
    }
    (workspace / "promotion-policy.yaml").write_text(
        yaml.safe_dump(policy_content), encoding="utf-8"
    )

    # Hunt file
    fm = {
        "hunt_id": "H-0010",
        "title": "Adversary T1059.001 PowerShell execution",
        "status": "planning",
        "date": "2026-10-27",
        "techniques": ["T1059.001"],
        "platform": ["windows"],
        "data_sources": ["process_creation"],
        "tags": ["draft", "auto-generated"],
        "bas_verified": bas_verified,
        "bas_provider": "caldera",
        "bas_status": bas_status,
        "bas_detection_triggered": bas_verified,
    }
    body = """# H-0010: Test Hunt

## LEARN: Prepare the Hunt

### Hypothesis Statement
Adversary uses PowerShell download cradles.

### Threat Context
Source CTI:
> CTI report detailing T1059.001 execution on endpoints.

### Justification
Test hunt justification.

### Threat Intel & Research
- Research Context: None
"""
    (hunts_dir / "H-0010.md").write_text(f"---\n{yaml.safe_dump(fm)}---\n{body}", encoding="utf-8")

    # Dummy query file so missing_sigma does not trigger
    (queries_dir / "rule.yml").write_text("title: Test Rule\n", encoding="utf-8")

    return workspace


def test_promotion_policy_blocks_on_bas_failure(tmp_path: Path) -> None:
    workspace = _setup_test_workspace(tmp_path, bas_verified=False, bas_status="detection_miss")
    decision = evaluate_promotion(workspace, "H-0010")

    assert decision.review_required is True
    assert decision.eligible is False
    assert any(
        "live adversary emulation verification failed (detection_miss)" in r
        for r in decision.reasons
    )


def test_promotion_policy_ignores_skipped_bas(tmp_path: Path) -> None:
    workspace = _setup_test_workspace(tmp_path, bas_verified=False, bas_status="skipped")
    hunt = workspace / "hunts" / "2026" / "Q4" / "H-0010.md"
    text = hunt.read_text(encoding="utf-8").replace(
        "bas_verified: false", "bas_verified: false\nbas_live: false"
    )
    # Remove bas_verified so skipped looks like a normal optional skip
    text = text.replace("bas_verified: false\n", "")
    hunt.write_text(text, encoding="utf-8")
    decision = evaluate_promotion(workspace, "H-0010")
    assert not any("adversary emulation" in r for r in decision.reasons)


def test_promotion_policy_ignores_mock_bas_failure(tmp_path: Path) -> None:
    workspace = _setup_test_workspace(tmp_path, bas_verified=False, bas_status="simulation_match")
    hunt = workspace / "hunts" / "2026" / "Q4" / "H-0010.md"
    text = hunt.read_text(encoding="utf-8").replace("bas_provider: caldera", "bas_provider: mock")
    hunt.write_text(text, encoding="utf-8")
    decision = evaluate_promotion(workspace, "H-0010")
    assert not any("adversary emulation" in r for r in decision.reasons)


def test_promotion_policy_passes_on_bas_success(tmp_path: Path) -> None:
    workspace = _setup_test_workspace(
        tmp_path, bas_verified=True, bas_status="verified_true_positive"
    )
    decision = evaluate_promotion(workspace, "H-0010")

    assert not any("live adversary emulation verification failed" in r for r in decision.reasons)


def test_promotion_requires_review_of_new_generated_source_claims(tmp_path: Path) -> None:
    workspace = _setup_test_workspace(
        tmp_path, bas_verified=True, bas_status="verified_true_positive"
    )
    hunt = workspace / "hunts" / "2026" / "Q4" / "H-0010.md"
    hunt.write_text(
        hunt.read_text().replace(
            "hunt_id: H-0010", "hunt_id: H-0010\nsource_claims_reviewed: false"
        )
    )
    with pytest.raises(ValueError, match="source claims have not been reviewed"):
        evaluate_promotion(workspace, "H-0010")


def test_promotion_refuses_hash_rule_without_documented_field(tmp_path: Path) -> None:
    workspace = _setup_test_workspace(
        tmp_path, bas_verified=True, bas_status="verified_true_positive"
    )
    (workspace / "queries" / "H-0010" / "rule.yml").write_text(
        "logsource:\n  category: process_creation\ndetection:\n"
        "  selection:\n    Hashes|contains: SHA256=abc\n  condition: selection\n"
    )
    with pytest.raises(ValueError, match="image-hash field hashes is not verified"):
        evaluate_promotion(workspace, "H-0010")


def _set_status(workspace: Path, status: str, decision: str | None) -> None:
    hunt = workspace / "hunts" / "2026" / "Q4" / "H-0010.md"
    text = hunt.read_text(encoding="utf-8").replace("status: planning", f"status: {status}", 1)
    if decision:
        text = text.replace("hunt_id: H-0010", f"hunt_id: H-0010\nreview_decision: {decision}", 1)
    hunt.write_text(text, encoding="utf-8")


def test_a_hunt_approved_in_review_can_be_promoted(tmp_path: Path) -> None:
    workspace = _setup_test_workspace(
        tmp_path, bas_verified=True, bas_status="verified_true_positive"
    )
    from hecate_runner.source_review import approve_source_review, inspect_source_review

    _set_status(workspace, "active", "approved")
    with pytest.raises(ValueError, match="source claims"):
        evaluate_promotion(workspace, "H-0010")
    approve_source_review(
        workspace, "H-0010", digest=inspect_source_review(workspace, "H-0010"), reviewer="fixture"
    )
    assert evaluate_promotion(workspace, "H-0010").hunt_id == "H-0010"


@pytest.mark.parametrize(("status", "decision"), [("active", None), ("suppressed", "rejected")])
def test_unreviewed_active_and_rejected_hunts_cannot_be_promoted(
    tmp_path: Path, status: str, decision: str | None
) -> None:
    workspace = _setup_test_workspace(
        tmp_path, bas_verified=True, bas_status="verified_true_positive"
    )
    _set_status(workspace, status, decision)
    with pytest.raises(ValueError, match="review-approved"):
        evaluate_promotion(workspace, "H-0010")


def test_hunt_with_unfilled_placeholder_requires_review(tmp_path: Path) -> None:
    workspace = _setup_test_workspace(
        tmp_path, bas_verified=True, bas_status="verified_true_positive"
    )
    hunt = workspace / "hunts" / "2026" / "Q4" / "H-0010.md"
    text = hunt.read_text(encoding="utf-8") + "\n| **Actor** | [Review CTI and populate] |\n"
    hunt.write_text(text, encoding="utf-8")

    decision = evaluate_promotion(workspace, "H-0010")
    assert decision.eligible is False
    assert decision.review_required is True
    assert any("Review CTI and populate" in r for r in decision.reasons)


def test_promotion_policy_flags_publish_check_blocking_finding(tmp_path: Path) -> None:
    workspace = _setup_test_workspace(
        tmp_path, bas_verified=True, bas_status="verified_true_positive"
    )
    # Add a rejected rule to queries/H-0010
    rejected_rule = """
title: Contradicted HTTP2 rule
description: attempts to detect network traffic despite guidance saying no signature exists
logsource:
  category: webserver
detection:
  selection:
    cs-method: GET
  condition: selection
hecate_review:
  verdict: reject
  unverified_contradiction: The rule attempts to detect exploitation through network signatures
"""
    (workspace / "queries" / "H-0010" / "rule.yml").write_text(rejected_rule, encoding="utf-8")
    # Private fixture omits publish_check_failed → defaults to review.
    # Public promotion-policy.yaml sets publish_check_failed: block.
    decision = evaluate_promotion(workspace, "H-0010")
    assert decision.eligible is False
    assert decision.review_required is True
    assert any("publish check blocking finding" in r for r in decision.reasons)


def test_public_policy_blocks_publish_check_failures(tmp_path: Path) -> None:
    workspace = _setup_test_workspace(
        tmp_path, bas_verified=True, bas_status="verified_true_positive"
    )
    policy = yaml.safe_load((workspace / "promotion-policy.yaml").read_text(encoding="utf-8"))
    policy["risk"]["publish_check_failed"] = "block"
    (workspace / "promotion-policy.yaml").write_text(yaml.safe_dump(policy), encoding="utf-8")
    rejected_rule = """
title: Contradicted HTTP2 rule
description: attempts to detect network traffic despite guidance saying no signature exists
logsource:
  category: webserver
detection:
  selection:
    cs-method: GET
  condition: selection
hecate_review:
  verdict: reject
  unverified_contradiction: The rule attempts to detect exploitation through network signatures
"""
    (workspace / "queries" / "H-0010" / "rule.yml").write_text(rejected_rule, encoding="utf-8")
    with pytest.raises(ValueError, match="publish check blocking finding"):
        evaluate_promotion(workspace, "H-0010")


def test_failed_holdout_cannot_be_promoted(tmp_path: Path) -> None:
    workspace = _setup_test_workspace(
        tmp_path, bas_verified=True, bas_status="verified_true_positive"
    )
    rule = workspace / "queries" / "H-0010" / "rule.yml"
    rule.write_text(rule.read_text() + "\nx_hecate_synthetic_holdout_status: failed\n")
    with pytest.raises(ValueError, match="withheld synthetic holdout failed"):
        evaluate_promotion(workspace, "H-0010")
