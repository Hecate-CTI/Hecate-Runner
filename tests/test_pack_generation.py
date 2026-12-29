"""Regression tests for source scope, packaging and disposable replay."""

import hashlib
import io
import json
from pathlib import Path
from unittest.mock import MagicMock
from zipfile import ZipFile

import pytest
from hecate_agent.core import attack_matrix
from hecate_agent.core.source_evidence import SourceEvidence
from typer.testing import CliRunner

from hecate_runner import pack_lab
from hecate_runner.cli import app
from hecate_runner.cti import CTIItem
from hecate_runner.hecate_client import HypothesisResult, TechniqueMetadata
from hecate_runner.orchestrator import Orchestrator
from hecate_runner.orchestrator_grounding import is_attack_reference
from hecate_runner.pack_generation import build

BRIEFS = Path(__file__).resolve().parents[1] / "examples/linux-briefs"
REFERENCE = "https://attack.mitre.org/techniques/T1505/003/"


def test_focused_review_keeps_source_technique_and_platform(settings, mock_hecate):
    orch = Orchestrator(settings=settings, hecate=mock_hecate, cti_provider=MagicMock())
    item = CTIItem(content=(BRIEFS / "03.txt").read_text(), source="manual", source_url=REFERENCE)
    orch._source_evidence = SourceEvidence(
        url=REFERENCE, text="An unrelated example on Windows with T1059.001."
    )
    assert "unrelated" not in orch._primary_evidence_text(item)
    assert is_attack_reference(REFERENCE + "#examples")
    assert not is_attack_reference("https://sample.test/techniques/T1505/003/")
    mock_hecate.candidate_techniques.return_value = []
    mock_hecate.lookup_technique.return_value = TechniqueMetadata(
        technique_id="T1505.003", name="Web Shell", found=True, platforms=["Windows", "Linux"]
    )
    hyp = HypothesisResult(hypothesis="An unrelated OAuth grant", techniques=["T1528"])
    _, platforms, _, stop = orch._execute_grounding_and_ttps_phase(
        item,
        hypothesis=hyp,
        research_id=None,
        sweep_inventory={},
        state=MagicMock(),
        parked_count=0,
    )
    assert stop is None
    assert platforms == ["Linux"]
    assert hyp.techniques == ["T1505.003"]
    assert [r["status"] for r in orch._technique_evidence] == ["requested"]


def test_pack_reproducible_and_manifest_covers_payload():
    raw = build(BRIEFS)
    assert raw == build(BRIEFS)
    with ZipFile(io.BytesIO(raw)) as z:
        root = "Hecate-Linux/"
        manifest = json.loads(z.read(root + "manifest.json"))
        assert set(z.namelist()) == {root + name for name in [*manifest, "manifest.json"]}
        for name, digest in manifest.items():
            assert digest == "sha256:" + hashlib.sha256(z.read(root + name)).hexdigest()
        report = json.loads(z.read(root + "validation.json"))
        assert report["elastic"] == "pending"
        assert report["records"] == 128
        assert len(report["expected_ids"]) == 8
        assert all(len(ids) == 4 for ids in report["expected_ids"].values())
        assert "process.parent.executable" in z.read(root + "hunts/LIN-03/rule.eql").decode()
        assert b"Defensive Linux" not in raw


@pytest.mark.parametrize(
    "extra", ["Windows and Linux T1053.003 cron file changes", (BRIEFS / "01.txt").read_text()]
)
def test_no_partial_output_or_overwrite(tmp_path, extra):
    (tmp_path / "a.txt").write_text((BRIEFS / "01.txt").read_text())
    (tmp_path / "b.txt").write_text(extra)
    out = tmp_path / "review.zip"
    args = ["generate-pack", str(tmp_path), str(out)]
    result = CliRunner().invoke(app, args)
    assert result.exit_code == 1 and "HOLD" in result.output
    assert not out.exists()
    (tmp_path / "b.txt").unlink()
    out.write_bytes(b"existing")
    assert CliRunner().invoke(app, args).exit_code == 1
    assert out.read_bytes() == b"existing"


def test_new_telemetry_paths_use_compiled_literals(tmp_path, monkeypatch):
    monkeypatch.setattr(attack_matrix, "is_using_stix", lambda: True)
    monkeypatch.setattr(attack_matrix, "get_technique", lambda tid: {"platforms": ["Linux"]})
    monkeypatch.setattr(attack_matrix, "get_superseding_technique_id", lambda tid: None)
    (tmp_path / "one.txt").write_text("On Linux, /opt/worker.2 spawned /bin/dash (T1059.004).")
    (tmp_path / "two.txt").write_text("Linux T1037.004 file write /etc/rc.local")
    (tmp_path / "three.txt").write_text("Linux T1685.006 file deletion /var/log/example.log")
    with ZipFile(io.BytesIO(build(tmp_path))) as z:
        eql = "\n".join(z.read(name).decode() for name in z.namelist() if name.endswith(".eql"))
        assert "/opt/worker[.]2" in eql and "/bin/dash" in eql and "/etc/rc[.]local" in eql
        assert 'event.type regex "deletion"' in eql
        assert "/var/log/example[.]log" in eql
        assert json.loads(z.read("Hecate-Linux/validation.json"))["records"] == 31


def test_disposable_lab_removes_container_on_failure(monkeypatch):
    docker = MagicMock(return_value="test-cid")
    monkeypatch.setattr(pack_lab, "_docker", docker)
    monkeypatch.setattr(pack_lab, "_request", MagicMock(side_effect=RuntimeError("failed")))
    with pytest.raises(RuntimeError, match="stopped"):
        pack_lab.replay({}, [], {})
    assert "--network=none" in docker.call_args_list[0].args
    assert "--pull=never" in docker.call_args_list[0].args
    docker.assert_called_with("rm", "-f", "-v", "test-cid")


@pytest.mark.parametrize("partial,actual", [(False, "unexpected"), (True, "expected")])
def test_equal_counts_do_not_hide_wrong_or_partial_results(monkeypatch, partial, actual):
    request = MagicMock(
        side_effect=[
            {"errors": False, "items": [{}]},
            {
                "is_partial": partial,
                "is_running": False,
                "hits": {"total": {"value": 1, "relation": "eq"}, "events": [{"_id": actual}]},
            },
        ]
    )
    monkeypatch.setattr(pack_lab, "_request", request)
    with pytest.raises(ValueError, match="mismatch"):
        pack_lab._check(
            "cid",
            {"demo": "file where true"},
            [{"id": "expected", "expected": "demo", "fields": {}}],
            "a",
        )
