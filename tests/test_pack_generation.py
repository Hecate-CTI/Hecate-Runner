"""Regression tests for source scope, packaging and disposable replay."""

import hashlib
import io
import json
from pathlib import Path
from unittest.mock import MagicMock, patch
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


def test_enterprise_profiles_cover_all_inputs_and_preserve_correlations():
    directory = BRIEFS.parent / "enterprise-briefs"
    with ZipFile(io.BytesIO(build(directory))) as pack:
        root = "Hecate-Review/"
        catalog = json.loads(pack.read(root + "catalog.json"))
        assert set(catalog) == {f.stem for f in directory.glob("*.txt")}
        assert len(catalog) == 15
        validation = json.loads(pack.read(root + "validation.json"))
        assert validation["records"] == 555 and validation["elastic"] == "pending"
        assert len(validation["enterprise"]["RANS-02"]["expected"]["findings"]) == 2
        for code in ("M365-03", "RANS-02"):
            assert pack.read(root + f"hunts/{code}/rule.eql").startswith(b"sequence by ")
            assert root + f"hunts/{code}/rule.yml" not in pack.namelist()
        assert b"__IDENTITY__" in pack.read(root + "hunts/AD-02/rule.eql")
        assert b"192.0.2.10" not in pack.read(root + "hunts/AD-02/rule.eql")
        assert b"organization.id" in pack.read(root + "hunt-options.json")
        assert b"__SOURCES__" in pack.read(root + "hunts/AD-02/rule.eql")
        assert all(k in catalog for k in validation["enterprise"])


def test_report_mode_reads_feed_items_and_keeps_evidence_private(tmp_path):
    item = {
        "content": "A member was added to Domain Admins.\nNo evidence of Defender antivirus being disabled.\nAn account joined Domain Admins.\nPrivate note abcdefghi."
    }
    raw = json.dumps(item).encode()
    (tmp_path / "feed.json").write_bytes(raw)
    (tmp_path / "copy.json").write_bytes(raw)
    (tmp_path / "other.txt").write_text("Excel launched PowerShell.\nAn unsupported event.")
    out = tmp_path / "new.zip"
    result = CliRunner().invoke(app, ["generate-pack", str(tmp_path), str(out), "--reports"])
    assert result.exit_code == 0, result.output
    with ZipFile(out) as pack:
        evidence = json.loads(pack.read("Hecate-Review/evidence.json"))
        assert set(evidence["candidates"]) == {"AD-01", "WIN-01"}
        assert len(evidence["sources"]) == 2
        assert evidence["unselected_passages"] == 3
        assert [x["passage_number"] for x in evidence["candidates"]["AD-01"]] == [1, 3]
        assert "sha256:" + hashlib.sha256(raw).hexdigest() in evidence["sources"]
        assert b"abcdefghi" not in out.read_bytes()


def test_nothing_supported_produces_no_zip(tmp_path):
    (tmp_path / "negative.txt").write_text("A tool downloads a PowerShell script.")
    with pytest.raises(ValueError, match="No supported"):
        build(tmp_path, reports=True)


def test_custom_control_sets_include_negative_variants():
    with ZipFile(io.BytesIO(build(BRIEFS.parent / "custom-briefs"))) as pack:
        report = json.loads(pack.read("Hecate-Review/validation.json"))
        assert report["records"] == 52
        assert all(
            record["expected"]["selected"] == [["0"]] for record in report["enterprise"].values()
        )


def test_lab_failure_leaves_no_artifact(tmp_path, monkeypatch):
    monkeypatch.setattr(pack_lab, "replay", MagicMock(side_effect=ValueError("failed replay")))
    out = tmp_path / "new.zip"
    (tmp_path / "a.txt").write_text("Excel launched PowerShell.")
    result = CliRunner().invoke(app, ["generate-pack", str(tmp_path), str(out), "--lab"])
    assert result.exit_code == 1 and not out.exists()


def test_swapped_sequence_and_missing_final_groups_are_rejected():
    from hecate_agent.agents.llm.sigma.enterprise import enterprise_rule

    from hecate_runner.enterprise_controls import compare

    rule = enterprise_rule((BRIEFS.parent / "enterprise-briefs/RANS-02.txt").read_text())
    result = {
        "is_running": False,
        "is_partial": False,
        "hits": {
            "total": {"value": 1, "relation": "eq"},
            "sequences": [{"events": [{"_id": "2"}, {"_id": "1"}]}],
        },
    }
    with pytest.raises(ValueError, match="identity mismatch"):
        compare(rule, result, {"selected": [["1", "2"]]})
    result["hits"]["sequences"][0]["events"].reverse()
    with (
        pytest.raises(ValueError, match="Final finding"),
        patch(
            "hecate_runner.enterprise_controls.runpy.run_path",
            return_value={"review": lambda *args: []},
        ),
    ):
        compare(rule, result, {"selected": [["1", "2"]], "findings": [["1", "2"]]})
