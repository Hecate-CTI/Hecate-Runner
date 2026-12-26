"""Exercise a frozen account correlation without allowing live or single-event execution."""

from __future__ import annotations

import hashlib
import json

import pytest
from typer.testing import CliRunner

from hecate_runner.continuous_replay import evaluate_hunt_replay
from hecate_runner.draft_quality import rule_problem
from hecate_runner.rdp_replay import PROFILE, RdpRule, score_windows

RULE = """title: Multiple RDP accounts
logsource: {category: authentication}
detection:
  selection:
    LogonType: 10
    IpAddress|cidr: [10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16]
  condition: selection | count(TargetUserName) by IpAddress > 3
"""
BATCH = {"type": PROFILE, "window": "batch"}
TIMED = {"type": PROFILE, "window_seconds": 60}


def login(name, ip="10.20.3.4", **changes):
    return {"EventID": 4624, "LogonType": 10, "TargetUserName": name, "IpAddress": ip, **changes}


def users(n, ip="10.20.3.4"):
    return [login("fixture" + str(i), ip) for i in range(n)]


def timed(name, stamp):
    return login(name, **{"@timestamp": stamp})


def test_threshold_per_address_and_distinct_casefolded_users():
    import yaml

    assert rule_problem(yaml.safe_load(RULE), "accounts.yml")
    rule = RdpRule.parse(RULE, BATCH)
    assert rule.matches(users(4))
    assert rule.matches(users(4, "172.31.255.3"))
    assert rule.matches(users(4, "192.168.2.1"))
    assert not rule.matches(users(3) * 2 + [login(" FIXTURE2 ")] + users(3, "10.4.5.6"))
    assert not rule.matches(users(4, "172.32.0.1"))
    assert not RdpRule.parse(RULE.replace("> 3", "> 4"), BATCH).matches(users(4))
    assert not RdpRule.parse(RULE.replace("10.0.0.0/8", "10.0.0.0/24"), BATCH).matches(users(4))


@pytest.mark.parametrize(
    "other",
    [
        {},
        login(""),
        login(" "),
        login("-"),
        login("new", EventID=4625),
        login("new", LogonType=3),
        login("new", "bad"),
        login("new", "::1"),
        login("new", ""),
        {"IpAddress": "10.20.3.4", "TargetUserName": "new", "LogonType": 10},
    ],
)
def test_bad_record_is_never_counted(other):
    assert not RdpRule.parse(RULE, BATCH).matches([*users(3), other])


def test_rolling_boundary_order_and_repeated_user_expiration():
    rule = RdpRule.parse(RULE, TIMED)
    start = timed("first", "2026-01-01T00:00:00Z")
    early = [start, timed("second", "2026-01-01T00:00:30Z"), timed("third", "2026-01-01T00:00:44Z")]
    end = timed("fourth", "2026-01-01T01:01:00+01:00")
    assert rule.matches([timed("fourth", "2026-01-01T00:00:59.999Z"), *early])
    assert not rule.matches([end, *early])
    assert rule.matches([end, *early, timed("first", "2026-01-01T00:00:42Z")])
    with pytest.raises(ValueError, match="timezone"):
        rule.matches([*early, timed("fourth", "2026-01-01T00:00:50")])
    with pytest.raises(ValueError, match="timezone"):
        rule.matches([*early, login("fourth")])


@pytest.mark.parametrize(
    "profile",
    [
        None,
        {},
        {"type": PROFILE},
        {"type": PROFILE, "window_seconds": True},
        {"type": PROFILE, "window_seconds": 0},
        {**BATCH, "window_seconds": 60},
        {"type": "other", "window": "batch"},
    ],
)
def test_requires_explicit_supported_window(profile):
    with pytest.raises(ValueError):
        RdpRule.parse(RULE, profile)


@pytest.mark.parametrize(
    "invalid",
    [
        RULE.replace("authentication", "process_creation"),
        RULE.replace("authentication", "authentication, product: linux"),
        RULE.replace("IpAddress|cidr", "Other|cidr"),
        RULE.replace("10.0.0.0/8", "0.0.0.0/0"),
        RULE.replace("LogonType: 10", "LogonType: 10\n    EventID: 4625"),
        RULE.replace("LogonType: 10", "LogonType: 3\n    LogonType: 10"),
        RULE.replace("TargetUserName", "User"),
        RULE.replace("by IpAddress", "by Workstation"),
        RULE.replace(" > 3", " >= 3"),
        RULE.replace("selection |", "selection and extra |"),
        RULE.replace("  condition:", "  timeframe: 2m\n  condition:"),
        RULE + "correlation: {}\n",
        RULE.replace("LogonType: 10", "LogonType: 10\n    AnotherField: 7"),
    ],
)
def test_other_dialects_and_extra_predicates_fail_closed(invalid):
    with pytest.raises(ValueError, match="Unsupported RDP"):
        RdpRule.parse(invalid, BATCH)


def test_no_cross_window_state_or_duplicate_windows():
    case = dict(aggregation=BATCH, positive=[users(2)], benign=[users(3), users(4, "10.4.3.6")])
    result = score_windows(RULE, case)
    assert result["fn"] == result["fp"] == result["tn"] == 1
    assert result["status"] == "failed"
    case["benign"] = [users(2)[::-1]]
    with pytest.raises(ValueError, match="Duplicate"):
        score_windows(RULE, case)


def fixture(root, *, positive=None, benign=None, with_regression=True):
    path = root / "queries/H-0001/auth.yml"
    path.parent.mkdir(parents=True)
    path.write_text(RULE)
    common = dict(
        rule_sha256=hashlib.sha256(path.read_bytes()).hexdigest(),
        source_reference="private:review",
        aggregation=BATCH,
    )

    def save(directory, case):
        dest = root / ".hecate" / directory / "H-0001.json"
        dest.parent.mkdir(parents=True)
        dest.write_text(json.dumps(dict(schema=1, hunt_id="H-0001", rules={"auth.yml": case})))
        return hashlib.sha256(dest.read_bytes()).hexdigest()

    if with_regression:
        save("replay_cases", dict(common, positive=[users(4)], benign=[users(3)]))
    return save(
        "replay_holdouts",
        dict(
            common,
            rationale="separate windows",
            positive=positive if positive is not None else users(4, "10.8.0.12"),
            benign=benign if benign is not None else users(3, "10.8.0.13"),
        ),
    )


def test_pinned_batch_is_opt_in_and_respects_visibility(tmp_path):
    pin = fixture(tmp_path)
    visible = evaluate_hunt_replay(tmp_path, "H-0001")
    assert visible["passed_rules"] == 1
    assert visible["sample_events_count"] == 7 and visible["sample_windows_count"] == 2
    assert visible["holdout_rules_scored"] == 0
    result = evaluate_hunt_replay(tmp_path, "H-0001", holdout_sha256=pin)
    assert result["holdout_rules_passed"] == 1 and not result["live_validated"]
    row = result["rule_results"][0]
    assert row["holdout_evaluation_unit"] == row["evaluation_unit"] == "window"
    assert row["tp"] == row["tn"] == 1 and row["fp"] == row["fn"] == 0
    assert "fixture0" not in json.dumps(result)
    assert "10.8.0.12" not in json.dumps(result)
    with pytest.raises(ValueError, match="pin"):
        evaluate_hunt_replay(tmp_path, "H-0001", holdout_sha256="0" * 64)


def test_overlap_detects_account_case_and_new_clock(tmp_path):
    pin = fixture(
        tmp_path, positive=[timed(" FIXTURE1 ", "2026-01-02T00:00:00Z"), *users(4, "10.99.0.1")]
    )
    with pytest.raises(ValueError, match="Overlapping"):
        evaluate_hunt_replay(tmp_path, "H-0001", holdout_sha256=pin)


@pytest.mark.parametrize(
    "positive",
    [[], [{}], users(4) * 251, [login("name", category="other")], [login("name", nested={})]],
)
def test_invalid_pinned_window_rejected(tmp_path, positive):
    pin = fixture(tmp_path, positive=positive)
    with pytest.raises(ValueError):
        evaluate_hunt_replay(tmp_path, "H-0001", holdout_sha256=pin)


@pytest.mark.parametrize(("count", "reviewed", "code"), [(3, True, 0), (4, True, 1), (3, False, 2)])
def test_cli_exit_status(tmp_path, count, reviewed, code):
    from hecate_runner.cli import app

    pin = fixture(tmp_path, benign=users(count, "10.1.2.30"), with_regression=reviewed)
    result = CliRunner().invoke(
        app, ["replay-check", "H-0001", "--workspace", str(tmp_path), "--holdout-sha256", pin]
    )
    assert result.exit_code == code
    report = json.loads(result.stdout)
    assert report["holdout_rules_failed"] == int(count == 4)
