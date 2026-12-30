"""Regression coverage for the deployment audit snapshot."""

from pathlib import Path

import pytest
from typer.testing import CliRunner

from hecate_runner.cli import app
from hecate_runner.siem_deployment import deploy_queries_for_hunt
from hecate_runner.siem_drift import get_query_versions


@pytest.fixture
def query_file(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    monkeypatch.setenv("HECATE_WORKSPACE", str(tmp_path))
    monkeypatch.setenv("PYTHON_DOTENV_DISABLED", "1")
    hunt_path = tmp_path / "hunts" / "H-0200.md"
    hunt_path.parent.mkdir()
    hunt_path.write_text(
        "---\nhunt_id: H-0200\nstatus: active\nreview_decision: approved\npublish_check: pass\n---\n\n## Hunt\n",
        encoding="utf-8",
    )
    from hecate_runner.source_review import approve_source_review, inspect_source_review

    approve_source_review(
        tmp_path, "H-0200", digest=inspect_source_review(tmp_path, "H-0200"), reviewer="fixture"
    )
    query_path = tmp_path / "queries" / "H-0200" / "proc.spl"
    query_path.parent.mkdir(parents=True)
    query_path.write_text("search index=original\n", encoding="utf-8")
    query_path.with_suffix(".yml").write_text("title: fixture\n", encoding="utf-8")
    return query_path


def test_cli_records_submitted_query_even_if_file_changes(
    tmp_path: Path,
    query_file: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def deploy(*, query: str, **_kwargs: object) -> dict[str, object]:
        assert query == "search index=original"
        query_file.write_text("search index=edited\n", encoding="utf-8")
        return {"ok": True, "status": "deployed", "remote_id": "search-1"}

    monkeypatch.setattr("hecate_agent.api.deploy_transpiled_query", deploy)
    response = CliRunner().invoke(
        app, ["deploy-queries", "H-0200", "--live", "--target", "splunk_spl"]
    )

    assert response.exit_code == 0, response.output
    versions = get_query_versions(tmp_path, hunt_id="H-0200")
    assert len(versions) == 1
    assert versions[0]["query_content"] == "search index=original"
    assert versions[0]["remote_id"] == "search-1"
    assert versions[0]["deployed_by"] == "cli"


@pytest.mark.parametrize(("dry_run", "ok"), [(True, True), (False, False), (False, True)])
def test_only_successful_live_deployments_get_versions(
    tmp_path: Path,
    query_file: Path,
    monkeypatch: pytest.MonkeyPatch,
    dry_run: bool,
    ok: bool,
) -> None:
    monkeypatch.setattr(
        "hecate_agent.api.deploy_transpiled_query",
        lambda **_kwargs: {
            "ok": ok,
            "status": "dry_run" if dry_run else "deployed" if ok else "error",
            "remote_id": "search-1",
        },
    )

    (result,) = deploy_queries_for_hunt(
        tmp_path, "H-0200", dry_run, "splunk_spl", deployed_by="slack:U123"
    )

    if ok and not dry_run:
        assert result["query_version"] == 1
        assert get_query_versions(tmp_path, hunt_id="H-0200")[0]["deployed_by"] == "slack:U123"
    else:
        assert "query_version" not in result
        assert get_query_versions(tmp_path, hunt_id="H-0200") == []


def test_reporting_a_version_write_failure_preserves_remote_success(
    tmp_path: Path,
    query_file: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def unavailable(*_args: object, **_kwargs: object) -> int:
        raise OSError("database unavailable")

    monkeypatch.setattr("hecate_runner.siem_history.record_query_version", unavailable)
    monkeypatch.setattr(
        "hecate_agent.api.deploy_transpiled_query",
        lambda **_kwargs: {"ok": True, "status": "deployed", "remote_id": "search-1"},
    )

    (result,) = deploy_queries_for_hunt(tmp_path, "H-0200", False, "splunk_spl")

    assert result["ok"] is True
    assert result["status"] == "deployed"
    assert result["remote_id"] == "search-1"
    assert result["audit_warning"] in result["detail"]
