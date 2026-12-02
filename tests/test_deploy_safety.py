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
        f"{tag_line}"
        f"publish_check: {publish_check}\n"
        "---\n\n# Body\n",
        encoding="utf-8",
    )
    q = workspace / "queries" / hunt_id
    q.mkdir(parents=True, exist_ok=True)
    (q / "proc__test.spl").write_text('Image="*\\\\cmd.exe"', encoding="utf-8")
    return path


def test_live_deploy_allowed_for_validated_hunt(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    _write_hunt(ws)
    assert live_deploy_blockers(ws, "H-0200") == []
    assert_live_deploy_allowed(ws, "H-0200")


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
