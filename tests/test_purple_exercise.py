"""Tests for portfolio-wide purple team exercise and ATT&CK gap diagnosis."""

from __future__ import annotations

import json
from pathlib import Path
from unittest.mock import patch

import yaml
from typer.testing import CliRunner

from hecate_runner.cli import app
from hecate_runner.notifications import notify_purple_exercise
from hecate_runner.purple_exercise import (
    ORDERED_BUCKET_KEYS,
    build_gap_navigator_layer,
    render_purple_exercise_markdown,
    run_purple_exercise,
)
from hecate_runner.slack_blocks import build_purple_exercise_card


def _write_hunt(
    ws: Path,
    hunt_id: str,
    *,
    techniques: list[str],
    status: str = "active",
    extra_fm: dict | None = None,
    rules: dict[str, str] | None = None,
) -> None:
    fm: dict = {
        "id": hunt_id,
        "title": f"Hunt {hunt_id}",
        "status": status,
        "platform": "linux",
        "techniques": techniques,
    }
    if extra_fm:
        fm.update(extra_fm)
    hunt_path = ws / "hunts" / status / f"{hunt_id}.md"
    hunt_path.parent.mkdir(parents=True, exist_ok=True)
    hunt_path.write_text(f"---\n{yaml.safe_dump(fm, sort_keys=False)}---\n\n# {hunt_id}\n")

    if rules:
        qdir = ws / "queries" / hunt_id
        qdir.mkdir(parents=True, exist_ok=True)
        for fname, content in rules.items():
            (qdir / fname).write_text(content)


def _sigma_yaml(title: str, technique: str, *, holdout: str | None = None) -> str:
    doc: dict = {
        "title": title,
        "status": "experimental",
        "logsource": {"product": "linux", "category": "process_creation"},
        "tags": [f"attack.{technique.lower()}"],
        "detection": {"selection": {"Image|endswith": "/id"}, "condition": "selection"},
    }
    if holdout:
        doc["x_hecate_synthetic_holdout_status"] = holdout
    return yaml.safe_dump(doc, sort_keys=False)


def _write_bas_run(ws: Path, run_id: str, payload: dict) -> None:
    runs_dir = ws / ".hecate" / "bas" / "runs"
    runs_dir.mkdir(parents=True, exist_ok=True)
    (runs_dir / f"{run_id}.json").write_text(json.dumps(payload))


def _write_replay_result(ws: Path, hunt_id: str, payload: dict) -> None:
    rdir = ws / ".hecate" / "replay_results"
    rdir.mkdir(parents=True, exist_ok=True)
    (rdir / f"{hunt_id}.json").write_text(json.dumps(payload))


def test_portfolio_classifies_all_buckets_and_preserves_mock_honesty(tmp_path: Path) -> None:
    # 1. Verified SIEM alert
    _write_hunt(
        tmp_path,
        "H-0001",
        techniques=["T1059.004"],
        extra_fm={
            "bas_verified": True,
            "bas_status": "verified_true_positive",
            "bas_provider": "caldera",
            "bas_backend": "elastic",
            "bas_verification_scope": "siem_query",
            "bas_siem_alert_fired": True,
            "bas_fidelity_scope": "behavioral",
        },
        rules={"r1.yml": _sigma_yaml("Alert Verified", "T1059.004")},
    )

    # 2. Local BAS verified only (lab_fusion defaults siem_alert_fired=False -> NOT alert miss)
    _write_hunt(
        tmp_path,
        "H-0002",
        techniques=["T1082"],
        rules={"r2.yml": _sigma_yaml("Local BAS Verified", "T1082")},
    )
    _write_bas_run(
        tmp_path,
        "run-0002",
        {
            "hunt_id": "H-0002",
            "provider": "caldera",
            "backend": "lab_fusion",
            "verification_scope": "local_sensor_sigma",
            "fidelity_scope": "behavioral",
            "status": "verified_true_positive",
            "telemetry_arrived": True,
            "rule_triggered": True,
            "siem_alert_fired": False,
            "technique_id": "T1082",
            "verified_at": "2026-12-09T10:00:00+00:00",
        },
    )

    # 3. Alerting config miss (SIEM query matched without firing alert)
    _write_hunt(
        tmp_path,
        "H-0003",
        techniques=["T1087.001"],
        extra_fm={
            "bas_verified": False,
            "bas_status": "query_match",
            "bas_provider": "caldera",
            "bas_backend": "splunk",
            "bas_verification_scope": "siem_query",
            "bas_siem_alert_fired": False,
            "last_siem_verification_status": "query_match",
        },
        rules={"r3.yml": _sigma_yaml("Alert Miss", "T1087.001")},
    )

    # 4. Telemetry gap (telemetry missing beats offline replay pass)
    _write_hunt(
        tmp_path,
        "H-0004",
        techniques=["T1053.003"],
        extra_fm={
            "bas_status": "telemetry_missing",
            "bas_provider": "caldera",
            "last_siem_verification_status": "telemetry_missing",
        },
        rules={"r4.yml": _sigma_yaml("Telemetry Gap", "T1053.003")},
    )
    _write_replay_result(
        tmp_path,
        "H-0004",
        {
            "ok": True,
            "passed_rules": 1,
            "failed_rules": 0,
            "error_rules": 0,
            "not_assessed_rules": 0,
            "rule_results": [{"rule": "r4.yml", "status": "passed"}],
        },
    )

    # 5. Rule logic miss (replay failure or detection_miss)
    _write_hunt(
        tmp_path,
        "H-0005",
        techniques=["T1070.004"],
        extra_fm={"bas_status": "detection_miss", "bas_provider": "caldera"},
        rules={"r5.yml": _sigma_yaml("Rule Logic Miss", "T1070.004", holdout="failed")},
    )

    # 6. Synthetic / smoke only (must NOT count as live coverage)
    _write_hunt(
        tmp_path,
        "H-0006",
        techniques=["T1190"],
        extra_fm={
            "bas_verified": True,
            "bas_status": "verified_true_positive",
            "bas_provider": "caldera",
            "bas_fidelity_scope": "smoke_check",
        },
        rules={"r6.yml": _sigma_yaml("Smoke Only", "T1190")},
    )

    # 7. Untestable scope gap (skipped BAS, no replay)
    _write_hunt(
        tmp_path,
        "H-0007",
        techniques=["T1566.001"],
        extra_fm={"bas_status": "skipped", "platform": "windows"},
        rules={"r7.yml": _sigma_yaml("Untestable Scope", "T1566.001")},
    )

    # Retired hunt skipped by default
    _write_hunt(
        tmp_path,
        "H-0008",
        techniques=["T1016"],
        status="retired",
        rules={"r8.yml": _sigma_yaml("Retired", "T1016")},
    )

    report = run_purple_exercise(tmp_path)
    summary = report["summary"]
    by_hunt = {h["hunt_id"]: h for h in report["hunts"]}

    assert summary["total_hunts"] == 7
    assert "H-0008" not in by_hunt
    assert by_hunt["H-0001"]["bucket"] == "verified_alert"
    assert by_hunt["H-0002"]["bucket"] == "local_bas_verified"
    assert by_hunt["H-0003"]["bucket"] == "alerting_config_miss"
    assert by_hunt["H-0004"]["bucket"] == "telemetry_gap"
    assert by_hunt["H-0005"]["bucket"] == "rule_logic_miss"
    assert by_hunt["H-0006"]["bucket"] == "synthetic_or_smoke_only"
    assert by_hunt["H-0007"]["bucket"] == "untestable_scope_gap"

    cov = summary["coverage_metrics"]
    assert cov["live_alert_verified_pct"] == round(1 / 7 * 100, 1)
    assert cov["live_bas_verified_pct"] == round(2 / 7 * 100, 1)
    assert cov["synthetic_or_smoke_pct"] == round(1 / 7 * 100, 1)
    assert summary["has_actionable_gaps"] is True

    included = run_purple_exercise(tmp_path, include_retired=True)
    assert included["summary"]["total_hunts"] == 8


def test_bas_verified_rules_scoping_and_permission_error_resilience(tmp_path: Path) -> None:
    _write_hunt(
        tmp_path,
        "H-0010",
        techniques=["T1059.004", "T1046"],
        extra_fm={
            "bas_verified": True,
            "bas_status": "verified_true_positive",
            "bas_provider": "caldera",
            "bas_backend": "elastic",
            "bas_verification_scope": "siem_query",
            "bas_siem_alert_fired": True,
            "bas_fidelity_scope": "behavioral",
            "bas_verified_rules": ["verified_rule.yml"],
        },
        rules={
            "verified_rule.yml": _sigma_yaml("Verified Rule", "T1059.004"),
            "sibling_untested.yml": _sigma_yaml("Sibling Rule", "T1046"),
        },
    )
    _write_hunt(
        tmp_path,
        "H-0011",
        techniques=["T1082"],
        rules={"r11.yml": _sigma_yaml("Unreadable", "T1082")},
    )

    real_read_artifact = __import__(
        "hecate_runner.purple_exercise", fromlist=["read_artifact"]
    ).read_artifact

    def _mock_read(path: Path, workspace: Path) -> str:
        if "H-0011" in str(path):
            raise PermissionError("Permission denied")
        return real_read_artifact(path, workspace)

    with patch("hecate_runner.purple_exercise.read_artifact", side_effect=_mock_read):
        report = run_purple_exercise(tmp_path)

    by_hunt = {h["hunt_id"]: h for h in report["hunts"]}
    rules_10 = {r["rule_file"]: r for r in by_hunt["H-0010"]["rules"]}
    assert rules_10["verified_rule.yml"]["bucket"] == "verified_alert"
    assert rules_10["sibling_untested.yml"]["bucket"] != "verified_alert"
    assert by_hunt["H-0011"]["bucket"] == "unreadable_or_error"
    assert report["summary"]["permission_denied_hunts"] == 1


def test_navigator_layer_markdown_slack_and_cli(tmp_path: Path) -> None:
    _write_hunt(
        tmp_path,
        "H-0020",
        techniques=["T1059.004"],
        extra_fm={
            "bas_verified": True,
            "bas_status": "verified_true_positive",
            "bas_provider": "caldera",
            "bas_siem_alert_fired": True,
            "bas_fidelity_scope": "behavioral",
        },
        rules={"r20.yml": _sigma_yaml("OK", "T1059.004")},
    )
    _write_hunt(
        tmp_path,
        "H-0021",
        techniques=["T1082"],
        extra_fm={"bas_status": "telemetry_missing", "bas_provider": "caldera"},
        rules={"r21.yml": _sigma_yaml("Gap", "T1082")},
    )

    report = run_purple_exercise(tmp_path)
    layer = build_gap_navigator_layer(report, name="Gap Test Layer")
    assert layer["name"] == "Gap Test Layer"
    assert layer["domain"] == "enterprise-attack"
    assert layer["versions"]["layer"] == "4.5"
    assert len(layer["legendItems"]) == len(ORDERED_BUCKET_KEYS)
    tech_map = {t["techniqueID"]: t for t in layer["techniques"]}
    assert tech_map["T1059.004"]["score"] == 100
    assert tech_map["T1082"]["score"] == 20

    md = render_purple_exercise_markdown(report)
    assert "H-0021" in md
    assert "telemetry_gap" in md

    cards = build_purple_exercise_card(report)
    assert len(cards) == 1
    assert cards[0]["blocks"][0]["type"] == "header"

    with patch("hecate_runner.notifications.SlackNotificationRouter") as router_cls:
        router_cls.return_value.is_configured = True
        router_cls.return_value.post_message.return_value = (True, "ok")
        from hecate_runner.config import Settings

        ok, msg = notify_purple_exercise(Settings(hecate_workspace=tmp_path), report)
        assert ok is True
        assert msg == "ok"

    out_json = tmp_path / "out" / "report.json"
    out_md = tmp_path / "out" / "report.md"
    out_layer = tmp_path / "out" / "layer.json"
    runner = CliRunner()
    res = runner.invoke(
        app,
        [
            "purple-exercise",
            "--workspace",
            str(tmp_path),
            "--output-json",
            str(out_json),
            "--output-markdown",
            str(out_md),
            "--output-layer",
            str(out_layer),
            "--fail-on-gap",
        ],
    )
    assert res.exit_code == 1
    assert json.loads(out_json.read_text())["summary"]["total_hunts"] == 2
    assert "T1082" in out_md.read_text()
    assert json.loads(out_layer.read_text())["domain"] == "enterprise-attack"


def test_rule_rollup_replay_rule_file_and_cli_formats(tmp_path: Path, monkeypatch: object) -> None:
    import sqlite3

    # 1. Replay using continuous_replay's real 'rule_file' key -> matches both rule & hunt
    _write_hunt(
        tmp_path,
        "H-0030",
        techniques=["T1070.004"],
        rules={"rm_rule.yml": _sigma_yaml("Deletion Miss", "T1070.004")},
    )
    _write_replay_result(
        tmp_path,
        "H-0030",
        {
            "ok": True,
            "passed_rules": 0,
            "failed_rules": 1,
            "error_rules": 0,
            "not_assessed_rules": 0,
            "rule_results": [{"rule_file": "rm_rule.yml", "status": "failed"}],
        },
    )

    # 2. Replay error_rules with otherwise verified BAS must report replay error cleanly
    _write_hunt(
        tmp_path,
        "H-0031",
        techniques=["T1059.004"],
        extra_fm={
            "bas_verified": True,
            "bas_status": "verified_true_positive",
            "bas_provider": "caldera",
            "bas_siem_alert_fired": True,
            "bas_fidelity_scope": "behavioral",
        },
        rules={"ok_rule.yml": _sigma_yaml("OK", "T1059.004")},
    )
    _write_replay_result(
        tmp_path,
        "H-0031",
        {
            "ok": True,
            "passed_rules": 0,
            "failed_rules": 0,
            "error_rules": 1,
            "not_assessed_rules": 0,
            "rule_results": [],
        },
    )

    # 3. Tracked disabled query in .hecate/siem/drift_history.db propagates to hunt level
    _write_hunt(
        tmp_path,
        "H-0032",
        techniques=["T1087.001"],
        rules={
            "enum.yml": _sigma_yaml("Account Enum", "T1087.001"),
            "enum.eql": "process where true",
        },
    )
    db_path = tmp_path / ".hecate" / "siem" / "drift_history.db"
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(db_path)
    conn.execute(
        "CREATE TABLE query_versions (hunt_id TEXT, target TEXT, file_name TEXT, version INTEGER, status TEXT)"
    )
    conn.execute(
        "INSERT INTO query_versions VALUES ('H-0032', 'elastic_eql', 'enum.eql', 1, 'disabled')"
    )
    conn.commit()
    conn.close()

    report = run_purple_exercise(tmp_path)
    by_hunt = {h["hunt_id"]: h for h in report["hunts"]}

    assert by_hunt["H-0030"]["bucket"] == "rule_logic_miss"
    assert by_hunt["H-0030"]["rules"][0]["bucket"] == "rule_logic_miss"
    assert by_hunt["H-0031"]["bucket"] == "rule_logic_miss"
    assert "Replay error_rules=1" in by_hunt["H-0031"]["remediation"]
    assert by_hunt["H-0032"]["bucket"] == "alerting_config_miss"
    assert by_hunt["H-0032"]["rules"][0]["bucket"] == "alerting_config_miss"

    # CLI --format json, --format markdown, --github-step-summary, and non-empty catalog fallback
    summary_file = tmp_path / "gh_summary.md"
    monkeypatch.setenv("GITHUB_STEP_SUMMARY", str(summary_file))  # type: ignore[attr-defined]
    monkeypatch.delenv("HECATE_BAS_AUTO_TECHNIQUES", raising=False)  # type: ignore[attr-defined]
    runner = CliRunner()
    json_res = runner.invoke(
        app,
        ["purple-exercise", "--workspace", str(tmp_path), "--format", "json"],
    )
    assert json_res.exit_code == 0
    assert json.loads(json_res.stdout)["summary"]["total_hunts"] == 3

    md_res = runner.invoke(
        app,
        [
            "purple-exercise",
            "--workspace",
            str(tmp_path),
            "--format",
            "markdown",
            "--github-step-summary",
        ],
    )
    assert md_res.exit_code == 0
    assert "H-0032" in md_res.stdout
    assert "H-0032" in summary_file.read_text()


def test_synthetic_lab_only_and_shared_bas_run_permissions(
    tmp_path: Path, monkeypatch: object
) -> None:
    import stat

    from hecate_runner.bas.runtime import save_bas_record
    from hecate_runner.config import Settings

    _write_hunt(
        tmp_path,
        "H-0043",
        techniques=["T1059.004"],
        extra_fm={"bas_status": "synthetic_lab_only", "bas_provider": "synthesized_probe"},
        rules={"r43.yml": _sigma_yaml("Synth Lab Only", "T1059.004")},
    )
    _write_hunt(
        tmp_path,
        "H-0046",
        techniques=["T1190"],
        extra_fm={"bas_status": "synthetic_lab_only", "bas_provider": "caldera"},
        rules={"r46.yml": _sigma_yaml("Synth Lab + Holdout Miss", "T1190", holdout="failed")},
    )

    report = run_purple_exercise(tmp_path)
    by_hunt = {h["hunt_id"]: h for h in report["hunts"]}
    assert by_hunt["H-0043"]["bucket"] == "synthetic_or_smoke_only"
    assert by_hunt["H-0043"]["evidence_tier"] == "synthetic_lab_only"
    assert by_hunt["H-0046"]["bucket"] == "rule_logic_miss"
    assert report["summary"]["coverage_metrics"]["live_bas_verified_pct"] == 0.0

    # Shared BAS run record permissions: 0o600 locally vs 0o640 when isolated
    monkeypatch.delenv("HECATE_SERVICE_ISOLATED", raising=False)  # type: ignore[attr-defined]
    s_local = Settings(hecate_workspace=tmp_path)
    rec_local = save_bas_record(s_local, {"hunt_id": "H-0043", "status": "synthetic_lab_only"})
    run_file_local = tmp_path / ".hecate" / "bas" / "runs" / f"{rec_local['run_id']}.json"
    assert stat.S_IMODE(run_file_local.stat().st_mode) == 0o600

    monkeypatch.setenv("HECATE_SERVICE_ISOLATED", "1")  # type: ignore[attr-defined]
    s_iso = Settings(hecate_workspace=tmp_path)
    rec_iso = save_bas_record(s_iso, {"hunt_id": "H-0043", "status": "synthetic_lab_only"})
    run_file_iso = tmp_path / ".hecate" / "bas" / "runs" / f"{rec_iso['run_id']}.json"
    assert stat.S_IMODE(run_file_iso.stat().st_mode) == 0o640
    state_file_iso = tmp_path / ".hecate" / "bas" / "state.json"
    assert stat.S_IMODE(state_file_iso.stat().st_mode) == 0o640


def test_edge_cases_timestamps_frontmatter_stubs_and_cli_errors(tmp_path: Path) -> None:
    # 1. Newer .500000+00:00 siem_query BAS run beats older Z run and stale frontmatter
    _write_hunt(
        tmp_path,
        "H-0901",
        techniques=["T1059.004"],
        extra_fm={"last_siem_verification_status": "telemetry_missing"},
        rules={"r1.yml": _sigma_yaml("Alert", "T1059.004")},
    )
    _write_bas_run(
        tmp_path,
        "old-z",
        {
            "hunt_id": "H-0901",
            "bas_provider": "caldera",
            "siem_backend": "elastic",
            "status": "telemetry_missing",
            "telemetry_arrived": False,
            "verified_at": "2026-12-10T01:00:00Z",
        },
    )
    _write_bas_run(
        tmp_path,
        "new-frac",
        {
            "hunt_id": "H-0901",
            "bas_provider": "caldera",
            "siem_backend": "elastic",
            "verification_scope": "siem_query",
            "status": "verified_true_positive",
            "telemetry_arrived": True,
            "rule_triggered": True,
            "siem_alert_fired": True,
            "verified_at": "2026-12-10T01:00:00.500000+00:00",
        },
    )

    # 2. Corrupt frontmatter surfaces unreadable_or_error instead of untestable_scope_gap
    bad_md = tmp_path / "hunts" / "active" / "H-0905.md"
    bad_md.parent.mkdir(parents=True, exist_ok=True)
    bad_md.write_text("---\n: : [unclosed\n---\n")

    # 3. Correlator stub does not inherit live BAS validation alongside valid behavioral rule
    _write_hunt(
        tmp_path,
        "H-0907",
        techniques=["T1082"],
        extra_fm={
            "bas_verified": True,
            "bas_status": "verified_true_positive",
            "bas_provider": "caldera",
            "bas_siem_alert_fired": True,
        },
        rules={
            "real.yml": _sigma_yaml("Real Rule", "T1082"),
            "incremental_ioc_H-0907.yml": yaml.safe_dump(
                {
                    "title": "Stub",
                    "description": "Incremental campaign detection stub",
                    "tags": ["attack.t1082"],
                    "detection": {"sel": {"a": 1}, "condition": "sel"},
                },
                sort_keys=False,
            ),
        },
    )

    report = run_purple_exercise(tmp_path)
    by_hunt = {h["hunt_id"]: h for h in report["hunts"]}
    assert by_hunt["H-0901"]["bucket"] == "verified_alert"
    assert by_hunt["H-0901"]["bas_summary"]["provider"] == "caldera"
    assert by_hunt["H-0905"]["bucket"] == "unreadable_or_error"
    assert by_hunt["H-0907"]["bucket"] == "verified_alert"
    rules_07 = {r["rule_file"]: r for r in by_hunt["H-0907"]["rules"]}
    assert rules_07["real.yml"]["bucket"] == "verified_alert"
    assert rules_07["incremental_ioc_H-0907.yml"]["bucket"] != "verified_alert"

    # 4. CLI handles traversal hunt filter & nonexistent workspace cleanly without traceback
    runner = CliRunner()
    res_hunt = runner.invoke(
        app, ["purple-exercise", "--workspace", str(tmp_path), "--hunt", "../etc/passwd"]
    )
    assert res_hunt.exit_code == 1
    assert res_hunt.exception is None or isinstance(res_hunt.exception, SystemExit)

    res_ws = runner.invoke(
        app, ["purple-exercise", "--workspace", str(tmp_path / "does_not_exist")]
    )
    assert res_ws.exit_code == 1
    assert res_ws.exception is None or isinstance(res_ws.exception, SystemExit)
