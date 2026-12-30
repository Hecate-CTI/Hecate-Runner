"""Tests for role-aware SIEM target filtering and isolated reader deploy skipping."""

from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock

import pytest
from hecate_agent import api

from hecate_runner.orchestrator import Orchestrator
from hecate_runner.siem_drift import reconcile_hunt_queries
from hecate_runner.siem_targets import (
    filter_configured_targets,
    is_isolated_read_only_worker,
    should_filter_wildcard_targets,
    target_has_credentials,
)
from hecate_runner.slack_bot import (
    deploy_queries_for_hunt,
    sync_queries_for_hunt,
    undeploy_queries_for_hunt,
)


def _fake_transpile() -> dict[str, SimpleNamespace]:
    return {
        "sentinel_kql": SimpleNamespace(success=True, query="DeviceProcessEvents | take 1"),
        "crowdstrike_cql": SimpleNamespace(success=True, query='Image="*/sh"'),
        "rapid7_leql": SimpleNamespace(success=True, query='where("process.name"=/sh/)'),
        "sentinelone_s1ql": SimpleNamespace(success=True, query='SrcProcName = "sh"'),
        "splunk_spl": SimpleNamespace(success=True, query='Image="*/sh"'),
        "elastic_eql": SimpleNamespace(success=True, query='process where process.name == "sh"'),
    }


def test_target_has_credentials_strict_and_platform_matrix() -> None:
    reader_env = {
        "HECATE_SERVICE_ISOLATED": "1",
        "HECATE_STRICT_CREDENTIAL_ROLES": "1",
        "SPLUNK_HOST": "https://splunk.local:8089",
        "SPLUNK_READ_TOKEN": "read-tok",
        "SPLUNK_TOKEN": "legacy-tok",
        "SPLUNK_PASSWORD": "p",
    }
    assert target_has_credentials("splunk_spl", role="read", env=reader_env) is True
    assert target_has_credentials("splunk_spl", role="write", env=reader_env) is False
    assert is_isolated_read_only_worker(reader_env) is True

    writer_env = {**reader_env, "SPLUNK_WRITE_TOKEN": "write-tok"}
    assert target_has_credentials("splunk_spl", role="write", env=writer_env) is True
    assert is_isolated_read_only_worker(writer_env) is False

    partial_sentinel = {
        "SENTINEL_WORKSPACE_ID": "ws",
        "SENTINEL_SUBSCRIPTION_ID": "sub",
        "SENTINEL_BEARER_TOKEN": "tok",
    }
    assert target_has_credentials("sentinel_kql", role="write", env=partial_sentinel) is False
    full_sentinel = {**partial_sentinel, "SENTINEL_RESOURCE_GROUP": "rg"}
    assert target_has_credentials("sentinel_kql", role="write", env=full_sentinel) is True

    assert target_has_credentials("crowdstrike_cql", env={"FALCON_API_TOKEN": "t"}) is True
    assert target_has_credentials("rapid7_leql", env={"RAPID7_API_KEY": "k"}) is True
    assert target_has_credentials("sentinelone_s1ql", env={"SENTINELONE_API_TOKEN": "s"}) is True
    assert target_has_credentials("elastic_eql", env={"ELASTIC_API_KEY": "e"}) is True
    assert (
        target_has_credentials("splunk_spl", env={"SPLUNK_HOST": "h", "SPLUNK_PASSWORD": "p"})
        is True
    )
    assert target_has_credentials("custom_siem", env={}) is True

    assert filter_configured_targets(
        ["sentinel_kql", "splunk_spl", "elastic_eql"], role="read", env=reader_env
    ) == ["splunk_spl"]


def test_should_filter_wildcard_targets_matrix() -> None:
    assert should_filter_wildcard_targets(role="write", env={}) is False
    assert (
        should_filter_wildcard_targets(role="write", env={"HECATE_SERVICE_ISOLATED": "1"}) is True
    )
    assert (
        should_filter_wildcard_targets(
            role="write", env={"SPLUNK_HOST": "https://splunk:8089", "SPLUNK_TOKEN": "tok"}
        )
        is True
    )


def test_orchestrator_skips_live_deploy_in_isolated_reader(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("HECATE_SERVICE_ISOLATED", "1")
    monkeypatch.setenv("HECATE_STRICT_CREDENTIAL_ROLES", "1")
    monkeypatch.setenv("SPLUNK_HOST", "https://splunk.local:8089")
    monkeypatch.setenv("SPLUNK_READ_TOKEN", "read-only-token")
    for k in (
        "SPLUNK_WRITE_TOKEN",
        "SPLUNK_TOKEN",
        "SPLUNK_API_TOKEN",
        "SPLUNK_PASSWORD",
        "SENTINEL_BEARER_TOKEN",
        "AZURE_ACCESS_TOKEN",
        "FALCON_API_TOKEN",
        "FALCON_BEARER_TOKEN",
        "RAPID7_API_KEY",
        "SENTINELONE_API_TOKEN",
        "ELASTIC_API_KEY",
    ):
        monkeypatch.delenv(k, raising=False)

    deploy_mock = Mock(return_value={"target": "splunk_spl", "status": "deployed"})
    monkeypatch.setattr(api, "deploy_transpiled_query", deploy_mock)

    engine = SimpleNamespace(settings=SimpleNamespace(siem_deploy_dry_run=False), trail=Mock())
    req = SimpleNamespace(hunt_id="H-0050")
    results = Orchestrator._deploy_native_queries(
        engine,
        req,
        [{"title": "Sweep", "rule_yaml": "title: Sweep", "_transpile": _fake_transpile()}],
        tmp_path,
    )

    assert results == []
    deploy_mock.assert_not_called()
    engine.trail.step.assert_called_once()
    assert engine.trail.step.call_args.args[0] == "deploy"


def test_orchestrator_filters_to_configured_splunk_target_and_keeps_dry_run_full(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    for k in (
        "HECATE_SERVICE_ISOLATED",
        "HECATE_STRICT_CREDENTIAL_ROLES",
        "SENTINEL_WORKSPACE_ID",
        "SENTINEL_SUBSCRIPTION_ID",
        "SENTINEL_RESOURCE_GROUP",
        "SENTINEL_BEARER_TOKEN",
        "AZURE_ACCESS_TOKEN",
        "FALCON_API_TOKEN",
        "FALCON_BEARER_TOKEN",
        "RAPID7_API_KEY",
        "SENTINELONE_API_TOKEN",
        "ELASTIC_API_KEY",
    ):
        monkeypatch.delenv(k, raising=False)
    monkeypatch.setenv("SPLUNK_HOST", "https://splunk.local:8089")
    monkeypatch.setenv("SPLUNK_TOKEN", "splunk-tok")

    deploy_mock = Mock(
        side_effect=lambda **kwargs: {"target": kwargs["target"], "status": "deployed"}
    )
    monkeypatch.setattr(api, "deploy_transpiled_query", deploy_mock)

    engine = SimpleNamespace(settings=SimpleNamespace(siem_deploy_dry_run=False), trail=Mock())
    req = SimpleNamespace(hunt_id="H-0050")
    results = Orchestrator._deploy_native_queries(
        engine,
        req,
        [{"title": "Sweep", "rule_yaml": "title: Sweep", "_transpile": _fake_transpile()}],
        tmp_path,
    )

    assert [r["target"] for r in results] == ["splunk_spl"]
    assert deploy_mock.call_count == 1
    assert deploy_mock.call_args.kwargs["target"] == "splunk_spl"

    # Dry-run remains full-fleet even when only Splunk credentials exist.
    deploy_mock.reset_mock()
    dry_engine = SimpleNamespace(settings=SimpleNamespace(siem_deploy_dry_run=True), trail=Mock())
    dry_results = Orchestrator._deploy_native_queries(
        dry_engine,
        req,
        [{"title": "Sweep", "rule_yaml": "title: Sweep", "_transpile": _fake_transpile()}],
        tmp_path,
    )
    assert len(dry_results) == 6


def test_orchestrator_skips_when_zero_live_targets_configured(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    for k in (
        "HECATE_SERVICE_ISOLATED",
        "HECATE_STRICT_CREDENTIAL_ROLES",
        "SPLUNK_URL",
        "SPLUNK_HOST",
        "SPLUNK_TOKEN",
        "SPLUNK_API_TOKEN",
        "SPLUNK_WRITE_TOKEN",
        "SPLUNK_PASSWORD",
        "SENTINEL_BEARER_TOKEN",
        "AZURE_ACCESS_TOKEN",
        "FALCON_API_TOKEN",
        "FALCON_BEARER_TOKEN",
        "RAPID7_API_KEY",
        "SENTINELONE_API_TOKEN",
        "ELASTIC_API_KEY",
    ):
        monkeypatch.delenv(k, raising=False)

    deploy_mock = Mock()
    monkeypatch.setattr(api, "deploy_transpiled_query", deploy_mock)

    engine = SimpleNamespace(settings=SimpleNamespace(siem_deploy_dry_run=False), trail=Mock())
    req = SimpleNamespace(hunt_id="H-0050")
    results = Orchestrator._deploy_native_queries(
        engine,
        req,
        [{"title": "Sweep", "rule_yaml": "title: Sweep", "_transpile": _fake_transpile()}],
        tmp_path,
    )

    assert results == []
    deploy_mock.assert_not_called()


def test_maintenance_wildcard_sync_deploy_reconcile_skip_unconfigured_targets(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    ws = tmp_path / "workspace"
    hunts_dir = ws / "hunts" / "2026" / "Q4"
    hunts_dir.mkdir(parents=True)
    (hunts_dir / "H-0050.md").write_text(
        "---\n"
        "id: H-0050\n"
        "title: Validated active hunt\n"
        "status: active\nreview_decision: approved\n"
        "readiness: lab_validated\n"
        "publish_check: pass\n"
        "---\n\n# Body\n",
        encoding="utf-8",
    )
    from hecate_runner.source_review import approve_source_review, inspect_source_review

    approve_source_review(
        ws, "H-0050", digest=inspect_source_review(ws, "H-0050"), reviewer="fixture"
    )
    q_dir = ws / "queries" / "H-0050"
    q_dir.mkdir(parents=True)
    for ext, text in {
        ".yml": "title: Hash fixture\n",
        ".spl": 'Hashes="*abc*"',
        ".kql": "DeviceProcessEvents",
        ".cql": "Hashes=/abc/",
        ".leql": "where(Hashes=/abc/)",
        ".s1ql": 'SrcProcImageSha256 = "abc"',
        ".eql": "process where true",
    }.items():
        (q_dir / f"process_creation__hash{ext}").write_text(text, encoding="utf-8")

    monkeypatch.setenv("PYTHON_DOTENV_DISABLED", "1")
    monkeypatch.setenv("HECATE_SERVICE_ISOLATED", "1")
    monkeypatch.setenv("HECATE_STRICT_CREDENTIAL_ROLES", "1")
    monkeypatch.setenv("SPLUNK_HOST", "https://splunk.local:8089")
    monkeypatch.setenv("SPLUNK_READ_TOKEN", "read-tok")
    monkeypatch.setenv("SPLUNK_WRITE_TOKEN", "write-tok")
    for k in (
        "SENTINEL_BEARER_TOKEN",
        "AZURE_ACCESS_TOKEN",
        "FALCON_API_TOKEN",
        "FALCON_BEARER_TOKEN",
        "RAPID7_API_KEY",
        "SENTINELONE_API_TOKEN",
        "ELASTIC_API_KEY",
    ):
        monkeypatch.delenv(k, raising=False)

    sync_calls: list[str] = []
    deploy_calls: list[str] = []
    undeploy_calls: list[str] = []

    monkeypatch.setattr(
        api,
        "sync_transpiled_query",
        lambda **kwargs: (
            sync_calls.append(kwargs["target"])
            or {"status": "missing_remote", "ok": False, "remote_id": "r1"}
        ),
    )
    monkeypatch.setattr(
        api,
        "deploy_transpiled_query",
        lambda **kwargs: (
            deploy_calls.append(kwargs["target"])
            or {"status": "deployed", "ok": True, "remote_id": "r1"}
        ),
    )
    monkeypatch.setattr(
        api,
        "undeploy_transpiled_query",
        lambda **kwargs: (
            undeploy_calls.append(kwargs["target"])
            or {"status": "undeployed", "ok": True, "remote_id": "r1"}
        ),
    )

    assert [r["target"] for r in sync_queries_for_hunt(ws, "H-0050", dry_run=False)] == [
        "splunk_spl"
    ]
    assert sync_calls == ["splunk_spl"]

    assert [r["target"] for r in deploy_queries_for_hunt(ws, "H-0050", dry_run=False)] == [
        "splunk_spl"
    ]
    assert deploy_calls == ["splunk_spl"]

    rec = reconcile_hunt_queries(ws, "H-0050", dry_run=False, force=True, actor="maintenance")
    assert [r["target"] for r in rec] == ["splunk_spl"]
    assert deploy_calls == ["splunk_spl", "splunk_spl"]

    assert [r["target"] for r in undeploy_queries_for_hunt(ws, "H-0050", dry_run=False)] == [
        "splunk_spl"
    ]
    assert undeploy_calls == ["splunk_spl"]

    # Explicit --target must still invoke the adapter even when unconfigured.
    sync_calls.clear()
    sync_queries_for_hunt(ws, "H-0050", dry_run=False, target="sentinel_kql")
    assert sync_calls == ["sentinel_kql"]
