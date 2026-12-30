"""Live deploy must fail closed on blocked / parked / unvalidated hunts."""

from __future__ import annotations

from pathlib import Path

import pytest

from hecate_runner.deploy_safety import (
    DeployBlockedError,
    assert_live_deploy_allowed,
    live_deploy_blockers,
)
from hecate_runner.slack_bot import deploy_queries_for_hunt


def _write_hunt(
    workspace: Path,
    hunt_id: str = "H-0200",
    *,
    publish_check: str = "pass",
    readiness: str = "lab_validated",
    status: str = "testing",
    tags: list[str] | None = None,
) -> Path:
    hunts = workspace / "hunts" / "2026" / "Q4"
    hunts.mkdir(parents=True, exist_ok=True)
    tag_line = ""
    if tags is not None:
        import json

        tag_line = f"tags: {json.dumps(tags)}\n"
    path = hunts / f"{hunt_id}.md"
    path.write_text(
        "---\n"
        f"id: {hunt_id}\n"
        f"title: Deploy safety fixture\n"
        f"status: {status}\n"
        f"readiness: {readiness}\n"
        "review_decision: approved\n"
        f"{tag_line}"
        f"publish_check: {publish_check}\n"
        "---\n\n# Body\n",
        encoding="utf-8",
    )
    q = workspace / "queries" / hunt_id
    q.mkdir(parents=True, exist_ok=True)
    (q / "proc__test.spl").write_text('Image="*\\\\cmd.exe"', encoding="utf-8")
    (q / "proc__test.yml").write_text("title: Deploy safety fixture\n", encoding="utf-8")
    if status == "testing":
        _attest(workspace, hunt_id)
    return path


def _attest(workspace: Path, hunt_id: str) -> None:
    from hecate_runner.source_review import approve_source_review, inspect_source_review

    approve_source_review(
        workspace, hunt_id, digest=inspect_source_review(workspace, hunt_id), reviewer="fixture"
    )


def test_live_deploy_allowed_for_validated_hunt(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    _write_hunt(ws)
    assert live_deploy_blockers(ws, "H-0200") == []
    assert_live_deploy_allowed(ws, "H-0200")


def test_new_draft_source_claim_review_cannot_be_bypassed_by_readiness(tmp_path: Path) -> None:
    from hecate_runner.source_review import approve_source_review, inspect_source_review

    ws = tmp_path / "ws"
    path = _write_hunt(ws, status="active")
    path.write_text(
        path.read_text().replace("status: active", "status: active\nsource_claims_reviewed: false")
    )
    assert any("source claims" in reason for reason in live_deploy_blockers(ws, "H-0200"))
    digest = inspect_source_review(ws, "H-0200")
    with pytest.raises(ValueError, match="digest did not match"):
        approve_source_review(ws, "H-0200", digest="wrong", reviewer="analyst")
    approve_source_review(ws, "H-0200", digest=digest, reviewer="analyst")
    assert live_deploy_blockers(ws, "H-0200") == []
    path.write_text(path.read_text() + "\nNew claim.\n")
    assert any("stale" in reason for reason in live_deploy_blockers(ws, "H-0200"))


def test_live_hash_rule_requires_verified_process_hash_field(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    _write_hunt(ws)
    rule = ws / "queries" / "H-0200" / "proc__hash.yml"
    rule.write_text(
        "logsource:\n  category: process_creation\ndetection:\n"
        "  selection:\n    Hashes|contains: SHA256=abc\n  condition: selection\n"
    )
    profile = ws / "knowledge" / "environment.md"
    profile.parent.mkdir()
    header = "## Telemetry availability contract\n| Source | Status | Index | Fields | Coverage | Retention | Evidence |\n"
    profile.write_text(
        header
        + "| Endpoint process and lineage | verified | main | `Image`, `CommandLine` | linux | 30d | checked |\n"
    )
    assert any("hashes" in reason for reason in live_deploy_blockers(ws, "H-0200"))
    profile.write_text(
        header
        + "| Endpoint process and lineage | verified | main | `Image`, `Hashes` | linux | 30d | checked |\n"
    )
    assert live_deploy_blockers(ws, "H-0200") == []
    profile.write_text(
        header + "| File events | verified | main | `Hashes` | linux | 30d | checked |\n"
    )
    assert any("hashes" in reason for reason in live_deploy_blockers(ws, "H-0200"))


def test_live_deploy_blocked_on_publish_check(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    _write_hunt(ws, publish_check="block")
    reasons = live_deploy_blockers(ws, "H-0200")
    assert "publish_check=block" in reasons
    with pytest.raises(DeployBlockedError):
        assert_live_deploy_allowed(ws, "H-0200")


def test_live_deploy_blocked_on_activation_gate_tags(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    _write_hunt(ws, tags=["parked", "activation-gate"])
    reasons = live_deploy_blockers(ws, "H-0200")
    assert any("activation-gate" in r for r in reasons)
    assert any("parked" in r for r in reasons)


def test_live_deploy_blocked_on_unvalidated_readiness(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    _write_hunt(ws, readiness="unvalidated")
    assert "readiness=unvalidated" in live_deploy_blockers(ws, "H-0200")


def test_live_deploy_blocked_on_planning_status(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    _write_hunt(ws, status="planning")
    assert "status=planning" in live_deploy_blockers(ws, "H-0200")


def test_live_deploy_blocked_without_hunt_markdown(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    q = ws / "queries" / "H-0201"
    q.mkdir(parents=True)
    (q / "proc__test.spl").write_text("search index=main", encoding="utf-8")
    reasons = live_deploy_blockers(ws, "H-0201")
    assert any("hunt markdown not found" in r for r in reasons)


def test_deploy_queries_dry_run_skips_gate(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    _write_hunt(ws, publish_check="block", readiness="unvalidated", status="planning")
    results = deploy_queries_for_hunt(ws, "H-0200", dry_run=True)
    assert len(results) == 1
    assert results[0]["status"] == "dry_run"


def test_deploy_queries_live_raises_when_blocked(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    _write_hunt(ws, publish_check="block")
    with pytest.raises(DeployBlockedError):
        deploy_queries_for_hunt(ws, "H-0200", dry_run=False)


def test_sync_queries_live_allows_blocked_or_planning_hunts(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from hecate_agent import api

    from hecate_runner.slack_bot import sync_queries_for_hunt

    ws = tmp_path / "ws"
    _write_hunt(ws, publish_check="block", readiness="unvalidated", status="planning")
    monkeypatch.setattr(
        api,
        "sync_transpiled_query",
        lambda **kwargs: {"status": "missing_remote", "ok": False, "remote_id": "r1"},
    )

    results = sync_queries_for_hunt(ws, "H-0200", dry_run=False)
    assert len(results) == 1
    assert results[0]["status"] == "missing_remote"


def test_reconcile_live_raises_when_blocked(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from hecate_agent import api

    from hecate_runner.siem_drift import reconcile_hunt_queries

    ws = tmp_path / "ws"
    _write_hunt(ws, publish_check="block", readiness="unvalidated", status="planning")
    deploy_calls: list[str] = []
    monkeypatch.setattr(
        api,
        "sync_transpiled_query",
        lambda **kwargs: {"status": "missing_remote", "ok": False, "remote_id": "r1"},
    )
    monkeypatch.setattr(
        api,
        "deploy_transpiled_query",
        lambda **kwargs: (
            deploy_calls.append(kwargs["target"])
            or {"status": "deployed", "ok": True, "remote_id": "r1"}
        ),
    )

    with pytest.raises(DeployBlockedError) as exc_info:
        reconcile_hunt_queries(ws, "H-0200", dry_run=False, force=True, actor="maintenance")
    assert "publish_check=block" in exc_info.value.reasons
    assert deploy_calls == []


def test_reconcile_dry_run_skips_gate(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from hecate_agent import api

    from hecate_runner.siem_drift import reconcile_hunt_queries

    ws = tmp_path / "ws"
    _write_hunt(ws, publish_check="block", status="planning")
    monkeypatch.setattr(
        api,
        "sync_transpiled_query",
        lambda **kwargs: {"status": "missing_remote", "ok": False, "remote_id": "r1"},
    )
    monkeypatch.setattr(
        api,
        "deploy_transpiled_query",
        lambda **kwargs: {"status": "dry_run", "ok": True, "remote_id": None},
    )

    results = reconcile_hunt_queries(ws, "H-0200", dry_run=True, force=True)
    assert len(results) == 1
    assert results[0]["ok"] is True


def test_reconcile_all_skips_blocked_hunts(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from hecate_agent import api

    from hecate_runner.siem_drift import reconcile_all_drifted_queries

    ws = tmp_path / "ws"
    _write_hunt(ws, "H-0200", publish_check="block", status="planning")
    _write_hunt(
        ws,
        "H-0201",
        publish_check="pass",
        readiness="lab_validated",
        status="active",
    )

    _attest(ws, "H-0201")
    monkeypatch.setattr(
        "hecate_runner.siem_drift.audit_workspace_queries",
        lambda *args, **kwargs: {
            "drifted_by_hunt": {},
            "missing_by_hunt": {
                "H-0200": [{"file": "proc__test.spl", "target": "splunk_spl"}],
                "H-0201": [{"file": "proc__test.spl", "target": "splunk_spl"}],
            },
        },
    )
    state = {"deployed": False}

    def _sync(**_kwargs: object) -> dict[str, object]:
        if state["deployed"]:
            return {"status": "in_sync", "ok": True, "remote_id": "r1"}
        return {"status": "missing_remote", "ok": False, "remote_id": "r1"}

    def _deploy(**_kwargs: object) -> dict[str, object]:
        state["deployed"] = True
        return {"status": "deployed", "ok": True, "remote_id": "r1"}

    monkeypatch.setattr(api, "sync_transpiled_query", _sync)
    monkeypatch.setattr(api, "deploy_transpiled_query", _deploy)

    summary = reconcile_all_drifted_queries(ws, dry_run=False, actor="maintenance")
    assert summary["total_blocked"] == 1
    assert summary["by_hunt"]["H-0200"][0]["status"] == "blocked"
    assert summary["total_reconciled"] >= 1
    assert "H-0201" in summary["by_hunt"]
    assert summary["by_hunt"]["H-0201"][0]["ok"] is True


def test_failed_holdout_blocks_live_deployment(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    _write_hunt(ws)
    rule = ws / "queries" / "H-0200" / "proc__test.yml"
    rule.write_text("title: Test\nx_hecate_synthetic_holdout_status: failed\n")
    assert any("withheld synthetic holdout failed" in x for x in live_deploy_blockers(ws, "H-0200"))
    rule.write_text("title: Test\nx_hecate_synthetic_holdout_status: passed\n")
    assert live_deploy_blockers(ws, "H-0200") == []


def test_smoke_check_cannot_claim_bas_verified(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    hunt = _write_hunt(ws)
    original = hunt.read_text()
    hunt.write_text(
        original.replace(
            "publish_check: pass",
            "bas_verified: true\nbas_fidelity_scope: smoke_check\npublish_check: pass",
        )
    )
    assert any("BAS is marked verified" in x for x in live_deploy_blockers(ws, "H-0200"))


@pytest.mark.parametrize(
    "metadata",
    [
        'bas_verified: "true"\nbas_live: "false"\nbas_provider: caldera',
        "bas_verified: true\nbas_provider: synthesized-probe",
        "bas_verified: true\nbas_type: synthetic_probe",
        'bas_verified: true\nbas_type: "synthetic-probe"',
    ],
)
def test_deploy_gate_rejects_string_and_alias_synthetic_bas_claims(
    tmp_path: Path, metadata: str
) -> None:
    ws = tmp_path / "ws"
    hunt = _write_hunt(ws)
    original = hunt.read_text()
    hunt.write_text(original.replace("publish_check: pass", f"{metadata}\npublish_check: pass"))
    assert any("BAS is marked verified" in x for x in live_deploy_blockers(ws, "H-0200"))

    hunt.write_text(
        original.replace(
            "publish_check: pass",
            "bas_verified: true\nbas_status: simulation_match\nbas_type: synthesized_probe\npublish_check: pass",
        )
    )
    assert any("BAS is marked verified" in x for x in live_deploy_blockers(ws, "H-0200"))


def test_source_review_survives_routine_execution_sweeps_but_not_claims(tmp_path: Path) -> None:
    from hecate_runner.lifecycle import record_hunt_execution
    from hecate_runner.source_review import approve_source_review, inspect_source_review

    ws = tmp_path / "ws"
    hunt = _write_hunt(ws, status="active")
    hunt.write_text(
        hunt.read_text().replace("status: active", "status: active\nsource_claims_reviewed: false")
    )
    digest = inspect_source_review(ws, "H-0200")
    approve_source_review(ws, "H-0200", digest=digest, reviewer="analyst")

    recorded = record_hunt_execution(
        ws,
        "H-0200",
        outcome="clean",
        matched_count=0,
        target="elastic",
        detail="Not observed across 4 attack sequence stages on elastic.",
    )
    assert recorded["ok"] is True
    assert live_deploy_blockers(ws, "H-0200") == []

    # Appending unreviewed prose after an execution block must still invalidate review.
    hunt.write_text(hunt.read_text() + "\nNew unreviewed claim.\n")
    assert any("stale" in reason for reason in live_deploy_blockers(ws, "H-0200"))

    # Incremental CTI updates must also require a fresh source review.
    approve_source_review(
        ws, "H-0200", digest=inspect_source_review(ws, "H-0200"), reviewer="analyst"
    )
    assert live_deploy_blockers(ws, "H-0200") == []
    hunt.write_text(
        hunt.read_text()
        + "\n\n## Incremental Threat Intel Update (2026-12-11T00:09:08Z)\n\nNew IOC\n"
    )
    assert any("stale" in reason for reason in live_deploy_blockers(ws, "H-0200"))


def test_active_legacy_and_pending_hunts_fail_closed(tmp_path: Path) -> None:
    path = _write_hunt(tmp_path, status="active")
    assert any("source claims" in s for s in live_deploy_blockers(tmp_path, "H-0200"))
    for decision in ("pending", "rejected", ""):
        path.write_text(
            path.read_text().replace("review_decision: approved", f"review_decision: {decision}")
        )
        _attest(tmp_path, "H-0200")
        assert any(
            "explicit analyst approval" in s for s in live_deploy_blockers(tmp_path, "H-0200")
        )
        path.write_text(
            path.read_text().replace(f"review_decision: {decision}", "review_decision: approved")
        )


def test_attestation_binds_release_query_set(tmp_path: Path) -> None:
    import hashlib

    path = _write_hunt(tmp_path, status="active")
    query = tmp_path / "queries/H-0200/proc__test.spl"
    header = "release_tier: experimental\n"
    path.write_text(path.read_text().replace("status: active", header + "status: active"))
    _attest(tmp_path, "H-0200")
    assert "release query inventory missing" in live_deploy_blockers(tmp_path, "H-0200")
    digest = hashlib.sha256(query.read_bytes()).hexdigest()
    rule = query.with_suffix(".yml")
    rule_digest = hashlib.sha256(rule.read_bytes()).hexdigest()
    path.write_text(
        path.read_text().replace(
            header,
            header + f"query_sha256:\n  {query.name}: {digest}\n  {rule.name}: {rule_digest}\n",
        )
    )
    _attest(tmp_path, "H-0200")
    assert not live_deploy_blockers(tmp_path, "H-0200")
    extra = query.with_suffix(".eql")
    extra.write_text("extra")
    assert live_deploy_blockers(tmp_path, "H-0200")
    extra.unlink()
    query.write_text("edited")
    assert live_deploy_blockers(tmp_path, "H-0200")
    query.unlink()
    assert live_deploy_blockers(tmp_path, "H-0200")


def test_source_review_edge_errors(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from hecate_runner.source_review import (
        approve_source_review,
        inspect_source_review,
        source_review_blocker,
        source_review_digest,
    )

    with pytest.raises(ValueError, match="Valid hunt frontmatter"):
        source_review_digest("# no frontmatter\n")
    assert (
        source_review_blocker("# no frontmatter\n", {"source_claims_reviewed": True})
        == "source claim review cannot be verified"
    )
    with pytest.raises(ValueError, match="Hunt not found"):
        inspect_source_review(tmp_path, "H-9999")
    with pytest.raises(ValueError, match="Reviewer is required"):
        approve_source_review(tmp_path, "H-0200", digest="abc", reviewer="  ")
    with pytest.raises(ValueError, match="Hunt not found"):
        approve_source_review(tmp_path, "H-9999", digest="abc", reviewer="analyst")

    ws = tmp_path / "ws"
    _write_hunt(ws)
    digest = inspect_source_review(ws, "H-0200")
    monkeypatch.setattr("hecate_runner.slack_bot._update_frontmatter", lambda *_args: None)
    with pytest.raises(ValueError, match="Valid hunt frontmatter"):
        approve_source_review(ws, "H-0200", digest=digest, reviewer="analyst")


def test_deploy_safety_malformed_yaml_tags_and_release_inventory(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from hecate_runner.deploy_safety import _tag_set, release_query_blockers

    assert _tag_set({"tags": "Parked"}) == {"parked"}
    assert _tag_set({"tags": 123}) == set()
    assert any("invalid hunt id" in r for r in live_deploy_blockers(tmp_path, "../bad"))

    ws = tmp_path / "ws"
    hunt = _write_hunt(ws, status="testing")
    bad_rule = ws / "queries" / "H-0200" / "broken.yml"
    bad_rule.write_text("logsource: [unclosed\n", encoding="utf-8")
    reasons = live_deploy_blockers(ws, "H-0200")
    assert any("cannot verify telemetry" in r for r in reasons)
    assert any("cannot verify validation status" in r for r in reasons)

    bad_rule.write_text("- just\n- a\n- list\n", encoding="utf-8")
    assert live_deploy_blockers(ws, "H-0200") == []
    bad_rule.write_text(
        "logsource:\n  category: process_creation\ndetection: not-a-dict\n", encoding="utf-8"
    )
    assert live_deploy_blockers(ws, "H-0200") == []

    # Release tier requires active status and rejects nested dirs / unreadable files
    hunt.write_text(
        hunt.read_text().replace("status: testing", "status: testing\nrelease_tier: t1")
    )
    _attest(ws, "H-0200")
    assert "release requires active status" in live_deploy_blockers(ws, "H-0200")

    nested = ws / "queries" / "H-0200" / "subdir"
    nested.mkdir()
    assert release_query_blockers(ws, "H-0200", {"query_sha256": {"a": "b"}}) == [
        "unexpected release query entry"
    ]
    nested.rmdir()
    bad_rule.write_bytes(b"\xff\xfe")
    assert release_query_blockers(ws, "H-0200", {"query_sha256": {"a": "b"}}) == [
        "release query inventory unreadable"
    ]

    # OSError reading hunt file fails closed
    monkeypatch.setattr(
        "hecate_runner.deploy_safety.read_artifact",
        lambda *_args, **_kwargs: (_ for _ in ()).throw(OSError("denied")),
    )
    assert any("could not read hunt file" in r for r in live_deploy_blockers(ws, "H-0200"))


def test_backtest_blockers_age_and_verdict_edges(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from types import SimpleNamespace

    from hecate_runner.deploy_safety import backtest_blockers

    naive_clean = SimpleNamespace(
        executed_at="2026-12-27T00:00:00",
        verdict="clean",
        max_rule_daily_hit_rate=0,
        max_daily_hits=5,
        detail="",
    )
    monkeypatch.setattr("hecate_runner.backtest.load_backtest_report", lambda *_: naive_clean)
    monkeypatch.setenv("HECATE_RUNNER_BACKTEST_MAX_AGE_DAYS", "not-an-int")
    assert backtest_blockers(tmp_path, "H-0200") == []

    bad_ts_inconclusive = SimpleNamespace(
        executed_at="not-a-timestamp",
        verdict="inconclusive",
        max_rule_daily_hit_rate=0,
        max_daily_hits=5,
        detail="missing data",
    )
    monkeypatch.setattr(
        "hecate_runner.backtest.load_backtest_report", lambda *_: bad_ts_inconclusive
    )
    assert backtest_blockers(tmp_path, "H-0200") == []
    assert any(
        "older than 7d" in r
        for r in backtest_blockers(
            tmp_path,
            "H-0200",
            settings=SimpleNamespace(require_backtest=True, backtest_max_age_days=7),
        )
    )

    from datetime import UTC, datetime

    fresh_inconclusive = SimpleNamespace(
        executed_at=datetime.now(UTC).isoformat(),
        verdict="inconclusive",
        max_rule_daily_hit_rate=0,
        max_daily_hits=5,
        detail="empty index",
    )
    monkeypatch.setattr(
        "hecate_runner.backtest.load_backtest_report", lambda *_: fresh_inconclusive
    )
    assert any(
        "verdict is 'inconclusive'" in r
        for r in backtest_blockers(
            tmp_path,
            "H-0200",
            settings=SimpleNamespace(require_backtest=True, backtest_max_age_days=7),
        )
    )
