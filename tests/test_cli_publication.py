"""Tests for source-review and publish-review CLI commands."""

from __future__ import annotations

from pathlib import Path
from unittest.mock import patch

from typer.testing import CliRunner

from hecate_runner.cli import app

runner = CliRunner()


def _write_hunt(workspace: Path, hunt_id: str = "H-0300") -> Path:
    hunt = workspace / "hunts" / "2026" / "Q4" / f"{hunt_id}.md"
    hunt.parent.mkdir(parents=True, exist_ok=True)
    hunt.write_text(
        f"---\nhunt_id: {hunt_id}\ntitle: CLI review fixture\nstatus: active\n---\n\n# Body\n",
        encoding="utf-8",
    )
    return hunt


def test_source_review_inspect_and_approve(tmp_path: Path, monkeypatch) -> None:
    _write_hunt(tmp_path)
    monkeypatch.setenv("HECATE_WORKSPACE", str(tmp_path))

    inspect_res = runner.invoke(app, ["source-review", "H-0300"])
    assert inspect_res.exit_code == 0
    flat_inspect = " ".join(inspect_res.output.split())
    assert "Hunt digest: " in flat_inspect
    assert "no approval was recorded" in flat_inspect
    digest = inspect_res.output.split("Hunt digest: ", 1)[1].splitlines()[0].strip()

    bad = runner.invoke(
        app, ["source-review", "H-0300", "--approve", "--digest", "wrong", "--reviewer", "analyst"]
    )
    assert bad.exit_code == 1
    assert "Source review refused" in bad.output

    ok = runner.invoke(
        app, ["source-review", "H-0300", "--approve", "--digest", digest, "--reviewer", "analyst"]
    )
    assert ok.exit_code == 0
    flat_ok = " ".join(ok.output.split())
    assert f"Recorded source-claim review for H-0300: {digest}" in flat_ok


def test_source_review_missing_hunt_exits_1(tmp_path: Path, monkeypatch) -> None:
    (tmp_path / "hunts").mkdir()
    monkeypatch.setenv("HECATE_WORKSPACE", str(tmp_path))

    res = runner.invoke(app, ["source-review", "H-9999"])
    assert res.exit_code == 1
    assert "Source review refused" in res.output


def test_publish_review_refuses_non_public_policy(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("HECATE_WORKSPACE", str(tmp_path))
    with patch(
        "hecate_runner.commands.publication.load_policy",
        return_value={"target_visibility": "private"},
    ):
        res = runner.invoke(app, ["publish-review", "H-0300"])
    assert res.exit_code == 1
    assert "public GitHub destinations" in res.output


def test_publish_review_inspect_and_approve(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("HECATE_WORKSPACE", str(tmp_path))
    preview = {
        "destination": "org/public-repo",
        "digest": "deadbeef",
        "review_directory": str(tmp_path / "preview"),
        "files": {"hunts/H-0300.md": "content"},
    }
    with (
        patch(
            "hecate_runner.commands.publication.load_policy",
            return_value={"target_visibility": "public"},
        ),
        patch(
            "hecate_runner.commands.publication._snapshot_bundle",
            return_value=({"hunts/H-0300.md": "content"}, {}),
        ),
        patch(
            "hecate_runner.commands.publication.prepare_public_review",
            return_value=preview,
        ),
        patch("hecate_runner.commands.publication.approve_public_review") as mock_approve,
        patch(
            "hecate_runner.commands.publication.enqueue_hunt",
            return_value="queued",
        ) as mock_enqueue,
    ):
        insp = runner.invoke(app, ["publish-review", "H-0300"])
        assert insp.exit_code == 0
        assert "Destination: org/public-repo" in insp.output
        assert "Review digest: deadbeef" in insp.output
        assert "Files: 1" in insp.output
        assert "Nothing was uploaded" in insp.output
        mock_approve.assert_not_called()

        app_res = runner.invoke(
            app,
            [
                "publish-review",
                "H-0300",
                "--approve",
                "--digest",
                "deadbeef",
                "--reviewer",
                "analyst",
                "--rights",
                "original",
                "--privacy-checked",
                "--redistribution-checked",
            ],
        )
        assert app_res.exit_code == 0
        assert "outbox status: queued" in " ".join(app_res.output.split())
        mock_approve.assert_called_once()
        mock_enqueue.assert_called_once()


def test_publish_review_runtime_error_exits_1(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("HECATE_WORKSPACE", str(tmp_path))
    with (
        patch(
            "hecate_runner.commands.publication.load_policy",
            return_value={"target_visibility": "public"},
        ),
        patch(
            "hecate_runner.commands.publication._snapshot_bundle",
            side_effect=RuntimeError("bundle failed"),
        ),
    ):
        res = runner.invoke(app, ["publish-review", "H-0300"])
    assert res.exit_code == 1
    assert "Public review refused" in res.output
    assert "bundle failed" in res.output
