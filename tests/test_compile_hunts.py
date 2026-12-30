"""Exercise both the local and replay paths without calling a model or Elastic."""

import hashlib
import json
from pathlib import Path
from unittest.mock import MagicMock
from zipfile import ZipFile

import pytest
import yaml
from hecate_agent.core.llm_provider import LLMResponse
from hecate_agent.core.sigma_evaluator import SigmaEvaluator
from typer.testing import CliRunner

from hecate_runner.cli import app
from hecate_runner.commands import behaviors

INVENTORY = Path(__file__).resolve().parents[1] / "examples/composition/telemetry.json"


@pytest.fixture
def sample(tmp_path, monkeypatch):
    factory = MagicMock()
    factory.return_value = MagicMock(spec=["complete", "model"], model="test")
    monkeypatch.setattr(behaviors.data_rules, "local_model", factory)
    events = [
        dict(id=1, subject="The operator", action=verb, object=target, family="cloud", platform="")
        for verb, target in [("exported", "a directory"), ("deleted", "a dashboard")]
    ]
    factory.return_value.complete.return_value = LLMResponse(
        json.dumps({"events": events}), 1, 1, "test", 1, 0
    )
    src = tmp_path / "feed.json"
    src.write_text(
        json.dumps(
            {
                "content": "The operator exported a directory then deleted a dashboard within 37 seconds.\nAn app can delete a dashboard.",
                "private": "sensitive metadata",
            }
        )
    )
    saved = tmp_path / "saved.json"
    assert CliRunner().invoke(app, ["extract-behaviors", str(src), str(saved)]).exit_code == 0
    return src, saved, factory


def run(src, out, saved=None, inventory=INVENTORY):
    args = ["compile-hunts", str(src), str(out), "--telemetry", str(inventory)]
    if saved:
        args.extend(["--behaviors", str(saved)])
    return CliRunner().invoke(app, args)


def test_fresh_and_replay_are_identical_private_review_bundles(tmp_path, sample):
    src, saved, factory = sample
    out = tmp_path / "new.zip"
    replay = tmp_path / "saved.zip"
    assert run(src, out).exit_code == 0
    r = run(src, replay, saved)
    assert r.exit_code == 0 and "0 model calls (replayed)" in r.output
    assert factory.call_count == 2
    assert out.read_bytes() == replay.read_bytes() and out.stat().st_mode & 0o777 == 0o600
    with ZipFile(out) as z:
        manifest = json.loads(z.read("manifest.json"))
        assert set(z.namelist()) == set(manifest) | {"manifest.json"}
        for name, digest in manifest.items():
            content = z.read(name)
            assert hashlib.sha256(content).hexdigest() == digest
            assert b"sensitive metadata" not in content and b"The operator" not in content
        review = json.loads(z.read("composition.json"))
        assert review["status"] == "review"
        assert review["exclusions"][0]["reason"] == "capability"
        assert len(review["candidates"]) == 3
        for rule in review["candidates"]:
            path = f"hunts/{rule['id']}/"
            assert (
                rule["evidence"][0][0]["source"]
                == "sha256:" + hashlib.sha256(src.read_bytes()).hexdigest()
            )
            assert rule["eql"] == z.read(path + "rule.eql").decode().strip()
            if rule["join_fields"]:
                assert "with maxspan=37s" in rule["eql"] and path + "rule.yml" not in manifest
                assert len(rule["evidence"][0]) == 2
            else:
                evaluator = SigmaEvaluator(yaml.safe_load(z.read(path + "rule.yml")))
                terms = rule["terms"][0]
                assert evaluator.matches(terms) and not evaluator.matches(
                    {**terms, "resource.type": "other"}
                )
    assert run(src, out).exit_code == 1 and factory.call_count == 2


@pytest.mark.parametrize(
    "change",
    [
        "source",
        "content_sha256",
        "status",
        "incomplete",
        "action_start",
        "object",
        "claim",
        "evidence",
        "gaps",
        "missing",
        "duplicate",
    ],
)
def test_replay_revalidates_source_and_each_event(tmp_path, sample, change):
    src, saved, factory = sample
    data = json.loads(saved.read_text())
    item = next(iter(data["sources"].values()))
    if change == "source":
        src.write_text(src.read_text() + " ")
    elif change == "status":
        data["status"] = "incomplete"
    elif change == "missing":
        item["events"] = []
    elif change == "duplicate":
        item["events"] *= 2
    elif change == "gaps":
        item["gaps"] = []
    elif change in item:
        item[change] = "corrupt"
    else:
        item["events"][0][change] = "corrupt"
    saved.write_text(json.dumps(data))
    out = tmp_path / "out.zip"
    r = run(src, out, saved)
    assert r.exit_code == 1 and not out.exists() and factory.call_count == 1
    assert "corrupt" not in r.output


def test_incompatible_inventory_yields_only_a_gap_report(tmp_path, sample):
    src, saved, _ = sample
    inventory = json.loads(INVENTORY.read_text())
    inventory["streams"][2]["fields"].pop("resource.type")
    mapping = tmp_path / "limited.json"
    mapping.write_text(json.dumps(inventory))
    out = tmp_path / "drafts.zip"
    assert run(src, out, saved, mapping).exit_code == 2
    with ZipFile(out) as z:
        assert not any(f.startswith("hunts/") for f in z.namelist())
        doc = json.loads(z.read("composition.json"))
        assert doc["status"] == "no_candidates"
        assert doc["gaps"][0]["details"][0]["fields"] == ["resource.type"]


def test_reject_duplicate_keys_before_inference(tmp_path, sample):
    src, _, factory = sample
    mapping = tmp_path / "map.json"
    mapping.write_text('{"streams":[], "streams":[]}')
    assert (
        run(src, tmp_path / "out.zip", inventory=mapping).exit_code == 1 and factory.call_count == 1
    )


def test_generate_pack_uses_same_compiler_for_saved_evidence(tmp_path, sample):
    src, saved, factory = sample
    out, legacy = tmp_path / "review.zip", tmp_path / "legacy.zip"
    assert run(src, legacy, saved).exit_code == 0
    result = CliRunner().invoke(
        app,
        [
            "generate-pack",
            str(src),
            str(out),
            "--telemetry",
            str(INVENTORY),
            "--behaviors",
            str(saved),
        ],
    )
    assert result.exit_code == 0 and factory.call_count == 1
    assert out.read_bytes() == legacy.read_bytes()


@pytest.mark.parametrize("case", ["exact", "excluded", "invalid", "rejected"])
def test_private_cycle_uses_existing_gates_and_never_publishes(
    case, tmp_path, settings, mock_hecate, monkeypatch, caplog
):
    from hecate_runner.cti.base import CTIItem
    from hecate_runner.orchestrator import build_orchestrator_for_item

    monkeypatch.setattr("hecate_runner.orchestrator.HecateClient", lambda **_: mock_hecate)
    provider = MagicMock()
    monkeypatch.setattr(behaviors.data_rules, "local_model", provider)
    settings.draft_telemetry = INVENTORY if case != "invalid" else tmp_path / "missing.json"
    settings.bas_enabled = settings.siem_deploy_enabled = settings.lab_hit_probe_enabled = True
    settings.github_publishing_enabled = settings.misp_publishing_enabled = True
    settings.purple_team_validation_enabled = True
    sentence = "On Windows, comet.exe spawned orbit.exe."
    text = "# Recommendations\n" + sentence if case == "excluded" else sentence
    orch = build_orchestrator_for_item(
        settings, CTIItem(source="manual", content=text, data_label="private")
    )
    if case == "rejected":
        monkeypatch.setattr(
            "hecate_runner.sigma_review_gate.discard_rejected_rules",
            lambda rules, **kwargs: ([], [{"title": "held", "reason": "held for review"}]),
        )
    side_effect = MagicMock()
    for method in (
        "_publish_github",
        "_publish_misp",
        "_notify_cycle",
        "_deploy_native_queries",
        "_run_bas_validation",
        "_send_threat_intake_notification",
        "_lookup_osint",
    ):
        monkeypatch.setattr(orch, method, side_effect)
    import logging

    monkeypatch.setattr("hecate_runner.notifications.notify_purple_team", side_effect)
    with caplog.at_level(logging.INFO):
        result = orch.run_once()
    side_effect.assert_not_called()
    for method in ("hypothesis_generator", "research_new", "source_evidence", "sigma_generator"):
        getattr(mock_hecate, method).assert_not_called()
    provider.return_value.complete.assert_not_called()
    assert result.generation and not result.generation.release_eligible, result
    if case == "exact":
        assert result.exit_code == 0 and result.generation.queries == 1
        assert result.generation.replayed == 1 and result.generation.matched == 1
        assert "Atomic Red Team" not in caplog.text
        assert "composed synthetic control" in caplog.text
        draft_md = next((settings.hecate_workspace / "hunts").rglob("H-*.md")).read_text()
        assert "Atomic Red Team test definitions" not in draft_md
        assert "composed synthetic controls (in-process Sigma only)" in draft_md
        assert "0 UNSUPPORTED" in draft_md or "UNSUPPORTED" not in draft_md
        assert "declared in the supplied telemetry inventory" in draft_md
        assert result.review_path and result.review_path.stat().st_mode & 0o777 == 0o600
        with ZipFile(result.review_path) as z:
            review = json.loads(z.read("composition.json"))
            assert len(review["candidates"]) == 1
            query = review["candidates"][0]["eql"]
            assert "comet.exe" in query and "orbit.exe" in query
            assert (
                query
                == next((settings.hecate_workspace / "queries").rglob("*.eql")).read_text().strip()
            )
    else:
        assert result.exit_code != 0 and not result.review_path and not result.generation.queries
        assert not list(settings.hecate_workspace.rglob("*.zip"))
        assert result.generation.status == ("incomplete" if case == "invalid" else "no_queries")


@pytest.mark.parametrize("failed", [True, False])
def test_mapped_lab_reuses_pack_replay_and_holds_mismatches(tmp_path, sample, monkeypatch, failed):
    from contextlib import nullcontext

    from hecate_runner import pack_lab

    src, saved, _ = sample
    out = tmp_path / "tested.zip"
    replay = MagicMock(side_effect=ValueError("mismatched IDs") if failed else None)
    monkeypatch.setattr(pack_lab, "_node", lambda: nullcontext("lab"))
    monkeypatch.setattr(pack_lab, "_enterprise", replay)
    result = CliRunner().invoke(
        app,
        [
            "generate-pack",
            str(src),
            str(out),
            "--telemetry",
            str(INVENTORY),
            "--behaviors",
            str(saved),
            "--lab",
        ],
    )
    replay.assert_called_once()
    datasets = replay.call_args.args[2]
    assert len(datasets) == 3
    sequence = next(data for data in datasets.values() if "late end" in data["labels"])
    assert {"outside end", "different actor end", "reverse end", "missing actor end"} <= set(
        sequence["labels"]
    )
    assert next(iter(sequence["expected"].values()))["selected"] == [["0", "1"]]
    if failed:
        assert result.exit_code != 0 and not out.exists()
    else:
        assert result.exit_code == 0
        with ZipFile(out) as z:
            report = json.loads(z.read("composition.json"))
            lab = report["lab"]
            assert not lab["release_eligible"] and set(lab["checks"]) == set(datasets)
            for rule in report["candidates"]:
                assert (
                    lab["checks"][rule["id"]]["eql_sha256"]
                    == hashlib.sha256(rule["eql"].encode()).hexdigest()
                )


def test_mixed_platform_draft_keeps_all_composed_rule_platforms(
    tmp_path, settings, mock_hecate, monkeypatch
):
    from hecate_agent.core.llm_provider import LLMResponse

    from hecate_runner.cti.base import CTIItem
    from hecate_runner.orchestrator import build_orchestrator_for_item

    monkeypatch.setattr("hecate_runner.orchestrator.HecateClient", lambda **_: mock_hecate)
    provider = MagicMock()
    provider.return_value = MagicMock(spec=["model", "provider_name", "complete"])
    provider.return_value.provider_name = "ollama"
    provider.return_value.model = "test"
    provider.return_value.complete.return_value = LLMResponse(
        json.dumps(
            {
                "events": [
                    {
                        "id": 2,
                        "subject": "the operator",
                        "action": "wrote",
                        "object": "/etc/cron.d/telemetry_sync",
                        "family": "file",
                        "platform": "Linux",
                    }
                ]
            }
        ),
        5,
        10,
        "test",
        1,
        0,
    )
    monkeypatch.setattr(behaviors.data_rules, "local_model", provider)
    settings.draft_telemetry = INVENTORY
    settings.bas_enabled = settings.siem_deploy_enabled = settings.lab_hit_probe_enabled = False
    settings.github_publishing_enabled = settings.misp_publishing_enabled = False
    settings.purple_team_validation_enabled = True
    text = (
        "On Windows, mshta.exe spawned regsvr32.exe.\n"
        "On Linux, the operator wrote /etc/cron.d/telemetry_sync."
    )
    orch = build_orchestrator_for_item(
        settings, CTIItem(source="manual", content=text, data_label="private")
    )
    result = orch.run_once()
    assert result.exit_code == 0 and result.generation and result.generation.queries == 2
    draft_md = next((settings.hecate_workspace / "hunts").rglob("H-*.md")).read_text()
    import yaml

    frontmatter = yaml.safe_load(draft_md.split("---", 2)[1])
    assert set(frontmatter["platform"]) == {"Linux", "Windows"}
    assert "Linux Audit & Sensor Requirements" in draft_md
    assert "Windows Audit Policies & Telemetry" in draft_md
