"""Synthetic toy records only. Active rule holdouts do not belong in git."""

import hashlib
import json

import pytest
from typer.testing import CliRunner

from hecate_runner.cli import app
from hecate_runner.replay_challenge import ChallengeError, evaluate_challenge

HUNT = "H-0100"
RULE = """title: Training flags
level: low
logsource:
  category: dns_query
  product: macos
detection:
  flag:
    QueryName|endswith: .lab.invalid
  condition: flag
"""


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def store(path, record, **kwargs):
    path.parent.mkdir(exist_ok=True, parents=True)
    path.write_text(json.dumps(dict(schema=1, hunt_id=HUNT, rules={"r.yml": record}, **kwargs)))
    return sha(path)


def event(s):
    return {"QueryName": s}


def sample(root, *, rule=RULE, visible=None, held=None):
    r = root / "queries" / HUNT / "r.yml"
    r.parent.mkdir(parents=True, exist_ok=True)
    r.write_text(rule)
    base = store(
        root / "tests/replay_cases/H-0100.json",
        dict(
            rule_sha256=sha(r),
            positive=[event("old.lab.invalid")],
            benign=[event("old.invalid")],
            context_only=[event("audit.lab.invalid")],
        ),
    )
    current = store(
        root / "challenges/H-0100.json",
        {
            "rule_sha256": sha(r),
            "source_reference": "procedure:review",
            "rationale": "namespace versus similar hostname",
            "probe_field": "QueryName",
            "positive": event("new.lab.invalid"),
            "admin": event("updates.invalid"),
            "near_miss": event("new-lab.invalid"),
            **(visible or {}),
        },
        regression_sha256=base,
    )
    return store(
        root / "withheld/H-0100.json",
        {
            "positive": event("private.lab.invalid"),
            "benign": event("private.lab.invalid.test"),
            **(held or {}),
        },
        regression_sha256=base,
        challenge_sha256=current,
    )


def test_no_implicit_holdout_or_publication(tmp_path):
    pin = sample(tmp_path)
    f = tmp_path / "withheld/H-0100.json"
    f.rename(tmp_path / "sealed")
    result = evaluate_challenge(tmp_path, HUNT, tmp_path)
    assert result["passed"] and result["rules"]["r.yml"]["withheld"] == "not_scored"
    assert result["withheld_sha256"] is None
    (tmp_path / "sealed").rename(f)
    before = {p: p.read_bytes() for p in tmp_path.rglob("*") if p.is_file()}
    report = evaluate_challenge(tmp_path, HUNT, tmp_path, pin)
    row = report["rules"]["r.yml"]
    assert row["visible_checks"] == 10 and row["platform_tested"]
    assert row["withheld"] == "passed" and row["passed"] and not report["live_validated"]
    assert "private.lab" not in json.dumps(report)
    assert before == {p: p.read_bytes() for p in tmp_path.rglob("*") if p.is_file()}


def test_no_product_means_no_platform_credit(tmp_path):
    sample(tmp_path, rule=RULE.replace("  product: macos", ""))
    row = evaluate_challenge(tmp_path, HUNT, tmp_path)["rules"]["r.yml"]
    assert row["visible_checks"] == 9 and not row["platform_tested"]


@pytest.mark.parametrize("key", ["positive", "admin", "near_miss"])
def test_visible_failure_not_rescued_by_withheld(tmp_path, key):
    pin = sample(
        tmp_path, visible={key: event("miss.invalid" if key == "positive" else "fp.lab.invalid")}
    )
    report = evaluate_challenge(tmp_path, HUNT, tmp_path, pin)
    assert not report["passed"] and report["rules"]["r.yml"]["failed_checks"] == [key]
    assert report["rules"]["r.yml"]["withheld"] == "passed"


@pytest.mark.parametrize(
    "held", [{"positive": event("private.miss")}, {"benign": event("private.fp.lab.invalid")}]
)
def test_withheld_failure_is_redacted_and_nonzero(tmp_path, held):
    pin = sample(tmp_path, held=held)
    result = invoke(tmp_path, pin)
    assert result.exit_code == 1 and "private." not in result.output
    assert json.loads(result.output)["rules"]["r.yml"]["withheld"] == "failed"


def invoke(root, pin):
    return CliRunner().invoke(
        app,
        [
            "replay-challenge",
            HUNT,
            "--workspace",
            str(root),
            "--cases",
            str(root),
            "--withheld-sha256",
            pin,
        ],
    )


@pytest.mark.parametrize(
    "name",
    [
        "old.lab.invalid",
        "audit.lab.invalid",
        "new.lab.invalid",
        "updates.invalid",
        "private.lab.invalid.test",
    ],
)
def test_group_leakage_even_with_rotating_metadata(tmp_path, name):
    pin = sample(tmp_path, held={"positive": {"queryname": name, "ProcessId": 123}})
    with pytest.raises(ChallengeError, match="Overlapping"):
        evaluate_challenge(tmp_path, HUNT, tmp_path, pin)


@pytest.mark.parametrize(
    "relative",
    [
        "queries/H-0100/r.yml",
        "tests/replay_cases/H-0100.json",
        "challenges/H-0100.json",
        "withheld/H-0100.json",
    ],
)
def test_even_whitespace_drift_invalidates_evidence(tmp_path, relative):
    pin = sample(tmp_path)
    f = tmp_path / relative
    f.write_bytes(f.read_bytes() + b"\r\n")
    assert invoke(tmp_path, pin).exit_code == 2


@pytest.mark.parametrize(
    "bad",
    [
        {},
        {"product": "linux", "QueryName": "a.invalid"},
        {"category": "process_creation"},
        {"QueryName": {"invalid": 1}},
        {"QueryName": "x", "queryname": "y"},
        {"QueryName": float("nan")},
        {"ProcessId": 1},
    ],
)
def test_invalid_event_not_treated_as_correct_rejection(tmp_path, bad):
    pin = sample(tmp_path, held={"benign": bad})
    assert invoke(tmp_path, pin).exit_code == 2


def test_cli_does_not_print_invalid_documents(tmp_path):
    pin = sample(tmp_path)
    (tmp_path / "withheld/H-0100.json").write_text('{"private":1,"private":2}')
    result = invoke(tmp_path, pin)
    assert result.exit_code == 2 and "private" not in result.output
    assert "Duplicate JSON" in result.output


def test_extra_rule_rejected(tmp_path):
    pin = sample(tmp_path)
    (tmp_path / "queries" / HUNT / "extra.yaml").write_text(RULE)
    with pytest.raises(ChallengeError, match="inventory"):
        evaluate_challenge(tmp_path, HUNT, tmp_path, pin)


def test_context_leads_cannot_be_promoted(tmp_path):
    sample(tmp_path, rule=RULE.replace("level: low", "level: high"))
    with pytest.raises(ChallengeError, match="severity"):
        evaluate_challenge(tmp_path, HUNT, tmp_path)


def test_bad_probe_and_invalid_rule_do_not_score(tmp_path):
    sample(tmp_path, visible={"probe_field": "missing"})
    with pytest.raises(ChallengeError, match="Probe"):
        evaluate_challenge(tmp_path, HUNT, tmp_path)
    sample(tmp_path, rule=RULE.replace("condition: flag", "condition: unknown"))
    with pytest.raises(ChallengeError, match="Invalid"):
        evaluate_challenge(tmp_path, HUNT, tmp_path)


def test_visible_only_rejects_missing_and_malformed_exclusion_inputs(tmp_path):
    rule = RULE.replace(
        "  condition: flag",
        """  approved:
    Provider: internal
  condition: flag and not approved""",
    )
    sample(
        tmp_path,
        rule=rule,
        visible={
            "positive": {"QueryName": "new.lab.invalid", "Provider": "external"},
            "probe_field": "Provider",
        },
    )
    result = evaluate_challenge(tmp_path, HUNT, tmp_path)
    assert result["rules"]["r.yml"]["failed_checks"] == ["missing", "malformed"]
    assert not result["passed"]


def test_cli_rejects_symlinked_withheld_document(tmp_path):
    pin = sample(tmp_path)
    path = tmp_path / "withheld/H-0100.json"
    path.rename(tmp_path / "other")
    path.symlink_to(tmp_path / "other")
    assert invoke(tmp_path, pin).exit_code == 2
