"""Regression tests for Batch 3 Runner efficiency fixes."""

from __future__ import annotations

from pathlib import Path
from unittest.mock import patch

from hecate_runner import deploy_safety, siem_drift
from hecate_runner.lifecycle import build_hunt_path_index
from hecate_runner.slack_blocks import build_runner_status_card
from hecate_runner.slack_bot import list_pending_hunts


def test_build_hunt_path_index_and_deploy_safety_single_rule_parse(tmp_path: Path) -> None:
    hunt = tmp_path / "hunts" / "2026" / "Q4" / "H-0500.md"
    hunt.parent.mkdir(parents=True)
    hunt.write_text(
        "---\nhunt_id: H-0500\ntitle: Test\nstatus: active\nreadiness: lab_validated\n"
        "review_decision: approved\npublish_check: pass\n---\n\n# Body\n",
        encoding="utf-8",
    )
    qdir = tmp_path / "queries" / "H-0500"
    qdir.mkdir(parents=True)
    (qdir / "proc__test.yml").write_text(
        "title: Sample\nlogsource:\n  category: process_creation\ndetection:\n"
        "  sel:\n    CommandLine|contains: whoami\n  condition: sel\n",
        encoding="utf-8",
    )
    index = build_hunt_path_index(tmp_path)
    assert index["H-0500"].resolve() == hunt.resolve()

    with patch(
        "hecate_runner.deploy_safety.yaml.safe_load", wraps=deploy_safety.yaml.safe_load
    ) as load:
        deploy_safety.live_deploy_blockers(
            tmp_path, "H-0500", hunt_path=index["H-0500"], env_fields={}
        )
    assert load.call_count == 1


def test_status_card_counts_parked_files_without_json_parsing(settings, monkeypatch) -> None:
    pdir = settings.cti_queue_dir_resolved / "parked"
    pdir.mkdir(parents=True, exist_ok=True)
    (pdir / "20261228T000000Z-aaaa1111.json").write_text("not-json", encoding="utf-8")
    hunt = settings.hecate_workspace / "hunts" / "2026" / "Q4" / "H-0501.md"
    hunt.parent.mkdir(parents=True, exist_ok=True)
    hunt.write_text(
        "---\nhunt_id: H-0501\nstatus: planning\n---\n" + ("body\n" * 50), encoding="utf-8"
    )

    blocks = build_runner_status_card(settings)
    assert blocks  # did not attempt to parse parked JSON
    pending = list_pending_hunts(settings.hecate_workspace)
    assert [h["hunt_id"] for h in pending] == ["H-0501"]


def test_audit_workspace_queries_reuses_worker_deployer_and_env(tmp_path: Path) -> None:
    hunt = tmp_path / "hunts" / "2026" / "Q4" / "H-0502.md"
    hunt.parent.mkdir(parents=True)
    hunt.write_text("---\nhunt_id: H-0502\nstatus: active\n---\n", encoding="utf-8")
    qdir = tmp_path / "queries" / "H-0502"
    qdir.mkdir(parents=True)
    (qdir / "a.eql").write_text("process where true", encoding="utf-8")

    calls: list[dict[str, object]] = []

    def fake_sync(ws, hunt_id, dry_run=True, target=None, deployer=None, skip_dotenv=False):
        calls.append({"hunt_id": hunt_id, "deployer": deployer, "skip_dotenv": skip_dotenv})
        return [{"file": "a.eql", "target": "elastic_eql", "status": "in_sync", "ok": True}]

    with (
        patch("hecate_runner.siem_drift.sync_queries_for_hunt", side_effect=fake_sync),
        patch("hecate_agent.api.get_query_deployer", return_value=object()) as get_dep,
    ):
        report = siem_drift.audit_workspace_queries(tmp_path, dry_run=True, force=True)
    assert report["in_sync_count"] == 1
    assert get_dep.call_count == 1
    assert calls[0]["skip_dotenv"] is True
    assert calls[0]["deployer"] is not None
