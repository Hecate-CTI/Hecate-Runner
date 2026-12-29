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
    monkeypatch.setattr(behaviors, "OllamaProvider", factory)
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
    assert r.exit_code == 0 and "0 local calls" in r.output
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
