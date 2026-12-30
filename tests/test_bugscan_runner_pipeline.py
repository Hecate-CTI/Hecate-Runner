"""Targeted regressions for Hecate-Runner pipeline bug scan findings (R1-R12, R14-R20)."""

from __future__ import annotations

import json
import signal
import time
import zipfile
from datetime import UTC, datetime
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest
from typer.testing import CliRunner

from hecate_runner import cli, pack_generation, pack_lab
from hecate_runner.cli import app
from hecate_runner.commands import behaviors, composition
from hecate_runner.config import Settings
from hecate_runner.hecate_client import HypothesisResult
from hecate_runner.hunt_writer import DraftHuntRequest, _defang_prose_iocs, render_draft
from hecate_runner.orchestrator import Orchestrator, RunResult
from hecate_runner.orchestrator_grounding import is_attack_reference
from hecate_runner.orchestrator_validation import run_bas_validation, run_purple_team_validation
from hecate_runner.purple_team import (
    _serialize_tuning_attempts,
    replay_events,
    replay_rule,
)
from hecate_runner.report_input import read_report

runner = CliRunner()

INVENTORY = Path(__file__).resolve().parents[1] / "examples/composition/telemetry.json"

BROAD_RULE = """title: Curl activity
logsource:
  product: linux
  category: process_creation
detection:
  selection:
    Image|endswith: /curl
  condition: selection
"""

GOOD_RULE = """title: Curl payload activity
logsource:
  product: linux
  category: process_creation
detection:
  selection:
    Image|endswith: /curl
    CommandLine|contains: /tmp/payload-
  condition: selection
"""


# --- R1 & R7: LLM routing, draft flags, offline fallback, help text ----------


@pytest.mark.parametrize("offline_val", ["none", "offline", "disabled", "NONE"])
def test_r1_offline_provider_uses_the_local_model(monkeypatch, offline_val):
    local = MagicMock(spec=["model", "provider_name", "complete"], provider_name="ollama")
    monkeypatch.setattr(behaviors.data_rules, "local_model", lambda: local)
    monkeypatch.setenv("HECATE_LLM_PROVIDER", offline_val)
    monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-should-not-be-used")
    create_mock = MagicMock(side_effect=AssertionError("create_provider must not be called"))
    monkeypatch.setattr(behaviors, "create_provider", create_mock)

    with behaviors.data_rules.job("public"):
        assert behaviors.extraction_session(4, 1000)._provider is local
    create_mock.assert_not_called()


def test_r1_public_input_routes_an_ollama_tag_locally_and_a_cloud_model_to_its_provider(
    monkeypatch,
):
    create_mock = MagicMock()
    monkeypatch.setattr(behaviors, "create_provider", create_mock)
    monkeypatch.delenv("HECATE_LLM_PROVIDER", raising=False)

    with behaviors.data_rules.job("public"):
        behaviors.extraction_session(4, 1000, model="qwen2.5:14b")
        create_mock.assert_called_once_with({"provider": "ollama", "model": "qwen2.5:14b"})
        behaviors.extraction_session(4, 1000, model="anthropic/claude-haiku-4-5")
        create_mock.assert_called_with({"model": "anthropic/claude-haiku-4-5"})


def test_r1_private_input_ignores_a_cloud_model_named_in_settings(monkeypatch):
    local = MagicMock(spec=["model", "provider_name", "complete"], provider_name="ollama")
    monkeypatch.setattr(behaviors.data_rules, "local_model", lambda: local)
    create_mock = MagicMock(side_effect=AssertionError("create_provider must not be called"))
    monkeypatch.setattr(behaviors, "create_provider", create_mock)
    with behaviors.data_rules.job("private"):
        session = behaviors.extraction_session(
            4, 1000, provider_name="litellm", model="anthropic/claude-sonnet-5-5"
        )
    assert session._provider is local


def test_r1_draft_forwards_llm_flags_and_settings_to_draft_review(monkeypatch, tmp_path):
    seen: dict[str, object] = {}

    def fake_build(settings: Settings, item, ignore_quota: bool = False):
        seen["settings"] = settings
        return type(
            "FakeOrch",
            (),
            {
                "run_once": staticmethod(
                    lambda dry_run=False: RunResult(outcome="draft_created", hunt_id="H-1")
                )
            },
        )()

    monkeypatch.setattr(cli, "build_orchestrator_for_item", fake_build)
    res = runner.invoke(
        app,
        [
            "draft",
            "On Windows, a.exe launched b.exe.",
            "--telemetry",
            str(INVENTORY),
            "--provider",
            "litellm",
            "--model",
            "anthropic/claude-sonnet-5-5",
            "--public-by",
            "Reviewer",
        ],
    )
    assert res.exit_code == 0, res.output
    s = seen["settings"]
    assert isinstance(s, Settings)
    assert s.hecate_llm_provider == "litellm"
    assert s.hecate_llm_model == "anthropic/claude-sonnet-5-5"
    assert s.draft_local is False

    res_local = runner.invoke(
        app,
        [
            "draft",
            "On Windows, a.exe launched b.exe.",
            "--telemetry",
            str(INVENTORY),
            "--local",
        ],
    )
    assert res_local.exit_code == 0, res_local.output
    s_local = seen["settings"]
    assert isinstance(s_local, Settings)
    assert s_local.draft_local is True
    assert s_local.hecate_llm_model is None

    # Verify Orchestrator forwards Settings LLM fields into draft_review().
    captured_kwargs: dict[str, object] = {}

    def fake_draft_review(*args, **kwargs):
        captured_kwargs.update(kwargs)
        return (
            {"candidates": [], "exclusions": [], "gaps": []},
            {"input_tokens": 0, "output_tokens": 0},
        )

    monkeypatch.setattr(composition, "draft_review", fake_draft_review)
    orch = Orchestrator(
        settings=Settings(
            _env_file=None,
            hecate_workspace=tmp_path,
            draft_telemetry=INVENTORY,
            hecate_llm_provider="litellm",
            hecate_llm_model="anthropic/claude-sonnet-5-5",
            draft_local=True,
        ),
        hecate=MagicMock(),
        cti_provider=MagicMock(),
    )
    orch._execute_hypothesis_phase(
        SimpleNamespace(source="manual", content="x", metadata={}),
        primary_intel_context="",
        research_id=None,
        intel_has_narrative=True,
        sweep_inventory={},
        state=MagicMock(),
        parked_count=0,
    )
    assert captured_kwargs == {
        "provider_name": "litellm",
        "model": "anthropic/claude-sonnet-5-5",
        "local_only": True,
    }


def test_r7_help_text_omits_anthropic_provider_name():
    for cmd in ("extract-behaviors", "compile-hunts", "generate-pack", "draft"):
        res = runner.invoke(app, [cmd, "--help"])
        assert res.exit_code == 0
        assert "litellm, anthropic" not in res.output
        assert "local extraction" not in res.output.lower()


# --- R2: ReDoS in purple_team.py ---------------------------------------------


def test_r2_script_endpoint_regex_is_linear_time():
    payload = "/a/" * 22 + "x.txt"
    t0 = time.perf_counter()
    replay_events([], [], cti_text=payload, enable_atomic=False)
    elapsed_ms = (time.perf_counter() - t0) * 1000
    assert elapsed_ms < 50.0, f"ReDoS regression: took {elapsed_ms:.2f} ms"
    t1 = time.perf_counter()
    replay_events([], [], cti_text="/a/" * 200 + "x.txt", enable_atomic=False)
    elapsed_long_ms = (time.perf_counter() - t1) * 1000
    assert elapsed_long_ms < 50.0, f"Long payload took {elapsed_long_ms:.2f} ms"


# --- R3, R4, R5: Private append-only attempts, pinned writes, stale cleanup --


def test_r3_replay_attempts_private_append_only_and_no_queries_fallback(tmp_path, monkeypatch):
    qdir = tmp_path / "queries" / "H-0002"
    qdir.mkdir(parents=True)
    rule_path = qdir / "bad.yml"
    rule_path.write_text(BROAD_RULE)
    (qdir / "bad.eql").write_text("stale")

    positive = [{"Image": "/usr/bin/curl", "CommandLine": f"curl /tmp/p-{i}"} for i in range(2)]
    benign = [{"Image": "/usr/bin/curl", "CommandLine": f"curl /opt/a-{i}"} for i in range(2)]

    orch = SimpleNamespace(
        settings=Settings(
            _env_file=None, hecate_workspace=tmp_path, purple_team_atomic_emulation=False
        ),
        trail=MagicMock(elapsed=1.0),
        _source_evidence=None,
        _indicator_records=[],
        _technique_evidence=[],
        _primary_evidence_text=lambda _item: "report",
    )
    req = DraftHuntRequest(
        hunt_id="H-0002",
        generated_at=datetime.now(UTC),
        hypothesis=HypothesisResult(hypothesis="test"),
        threat_intel="test",
        platforms=["linux"],
    )
    tuner = MagicMock()
    tuner.tune.side_effect = RuntimeError("tuner exploded")
    monkeypatch.setattr(
        "hecate_runner.purple_team.replay_events",
        lambda *a, **k: {"process_creation": positive},
    )
    monkeypatch.setattr("hecate_runner.purple_team.get_benign_sample_for_rule", lambda *a: benign)

    with (
        patch("hecate_agent.core.sigma_self_tuner.SigmaSelfTuner", return_value=tuner),
        patch("hecate_runner.notifications.notify_purple_team"),
    ):
        run_purple_team_validation(
            orch,
            req,
            [
                {
                    "rule_yaml": BROAD_RULE,
                    "path": str(rule_path),
                    "logsource_category": "process_creation",
                }
            ],
            qdir,
            SimpleNamespace(metadata={}),
        )
        run_purple_team_validation(
            orch,
            req,
            [
                {
                    "rule_yaml": BROAD_RULE,
                    "path": str(rule_path),
                    "logsource_category": "process_creation",
                }
            ],
            qdir,
            SimpleNamespace(metadata={}),
        )

    attempt_dir = tmp_path / ".hecate" / "replay_attempts" / "H-0002"
    assert (attempt_dir.stat().st_mode & 0o777) == 0o700
    latest = attempt_dir / "bad.json"
    assert latest.is_file() and (latest.stat().st_mode & 0o777) == 0o600
    data = json.loads(latest.read_text())
    assert data["attempts"][0]["outcome"] == "rejected_error"
    assert len(data["prior_runs"]) == 1
    history_files = [p for p in attempt_dir.glob("bad.*.json")]
    assert len(history_files) == 2
    assert all((p.stat().st_mode & 0o777) == 0o600 for p in history_files)

    # When hecate_workspace is unset, never write attempt JSON into queries/.
    orch_no_ws = SimpleNamespace(
        settings=SimpleNamespace(purple_team_atomic_emulation=False, hecate_workspace=None),
        trail=MagicMock(elapsed=1.0),
        _source_evidence=None,
        _indicator_records=[],
        _technique_evidence=[],
        _primary_evidence_text=lambda _item: "report",
    )
    with (
        patch("hecate_agent.core.sigma_self_tuner.SigmaSelfTuner", return_value=tuner),
        patch("hecate_runner.notifications.notify_purple_team"),
    ):
        run_purple_team_validation(
            orch_no_ws,
            req,
            [
                {
                    "rule_yaml": BROAD_RULE,
                    "path": str(rule_path),
                    "logsource_category": "process_creation",
                }
            ],
            qdir,
            SimpleNamespace(metadata={}),
        )
    assert not list(qdir.glob("*.json"))


def test_r4_r5_transpile_passes_workspace_and_removes_stale_siblings_on_failure(
    tmp_path, monkeypatch
):
    qdir = tmp_path / "queries" / "H-0003"
    qdir.mkdir(parents=True)
    rule_path = qdir / "bad.yml"
    good_path = qdir / "good.yml"
    rule_path.write_text(GOOD_RULE)
    (qdir / "bad.eql").write_text("stale eql")
    good_path.write_text(GOOD_RULE)

    seen_ws: list[Path | None] = []

    def fake_transpile(path: Path, text: str, *, workspace: Path | None = None):
        seen_ws.append(workspace)
        if path.name == "bad.yml":
            raise ValueError("conversion boom")
        return {"elastic_eql": SimpleNamespace(success=True, query="process where true")}

    orch = SimpleNamespace(
        settings=Settings(
            _env_file=None, hecate_workspace=tmp_path, purple_team_atomic_emulation=False
        ),
        trail=MagicMock(elapsed=1.0),
        _source_evidence=None,
        _indicator_records=[],
        _technique_evidence=[],
        _primary_evidence_text=lambda _item: "report",
    )
    req = DraftHuntRequest(
        hunt_id="H-0003",
        generated_at=datetime.now(UTC),
        hypothesis=HypothesisResult(hypothesis="test"),
        threat_intel="test",
        platforms=["linux"],
    )
    positive = [{"Image": "/usr/bin/curl", "CommandLine": "curl /tmp/payload-1"}]
    monkeypatch.setattr(
        "hecate_runner.purple_team.replay_events",
        lambda *a, **k: {"process_creation": positive},
    )
    monkeypatch.setattr("hecate_runner.purple_team.get_benign_sample_for_rule", lambda *a: [])
    monkeypatch.setattr("hecate_runner.native_queries.transpile_and_write_native", fake_transpile)

    rules = [
        {"rule_yaml": GOOD_RULE, "path": str(rule_path), "logsource_category": "process_creation"},
        {"rule_yaml": GOOD_RULE, "path": str(good_path), "logsource_category": "process_creation"},
    ]
    with patch("hecate_runner.notifications.notify_purple_team"):
        run_purple_team_validation(orch, req, rules, qdir, SimpleNamespace(metadata={}))

    assert seen_ws == [tmp_path, tmp_path]
    assert not rule_path.exists()
    assert not (qdir / "bad.eql").exists()
    assert rules[0]["purple_team"]["status"] == "error"
    assert rules[1]["purple_team"]["status"] == "self_consistent"
    assert req.purple_team_rules_replay_matched == 1
    assert req.generation_issue == "native query refresh failed"


# --- R6: tid initialized before try ------------------------------------------


def test_r6_no_unbound_local_when_atomic_import_fails(tmp_path):
    with patch.dict("sys.modules", {"hecate_agent.api": None}):
        replay_events([], [], techniques=["T1059"], enable_atomic=True)
        orch = SimpleNamespace(
            settings=Settings(
                _env_file=None, hecate_workspace=tmp_path, purple_team_atomic_emulation=True
            ),
            trail=MagicMock(elapsed=1.0),
            _source_evidence=None,
            _indicator_records=[],
            _technique_evidence=[],
            _primary_evidence_text=lambda _item: "report",
        )
        req = DraftHuntRequest(
            hunt_id="H-0006",
            generated_at=datetime.now(UTC),
            hypothesis=HypothesisResult(hypothesis="test"),
            threat_intel="test",
            platforms=["linux"],
        )
        run_purple_team_validation(
            orch,
            req,
            [{"rule_yaml": GOOD_RULE, "path": "", "logsource_category": "process_creation"}],
            tmp_path,
            SimpleNamespace(metadata={}),
        )


# --- R8: compile_command doesn't mislabel non-Docker RuntimeError ------------


def test_r8_compile_command_preserves_provider_runtime_error(tmp_path, monkeypatch):
    src = tmp_path / "r.txt"
    src.write_text("The operator exported a directory.")
    out = tmp_path / "out.zip"
    monkeypatch.setattr(
        composition,
        "extraction_session",
        MagicMock(side_effect=RuntimeError("No LLM provider configured")),
    )
    res = runner.invoke(app, ["compile-hunts", str(src), str(out), "--telemetry", str(INVENTORY)])
    assert res.exit_code == 1
    assert "No LLM provider configured" in res.output
    assert "Docker" not in res.output


# --- R9: pack_lab unique name, SIGTERM handler, cleanup doesn't mask error ---


def test_r9_pack_lab_cleanup_does_not_mask_original_error_and_uses_unique_name(monkeypatch):
    prev_handler = signal.getsignal(signal.SIGTERM)
    calls: list[tuple[str, ...]] = []

    def fake_docker(*args: str, data: str = "", timeout: int = 60) -> str:
        calls.append(args)
        if args[0] == "create":
            return "cid-123"
        if args[0] == "rm":
            raise RuntimeError("rm failed")
        return ""

    monkeypatch.setattr(pack_lab, "_docker", fake_docker)
    monkeypatch.setattr(
        pack_lab,
        "_request",
        MagicMock(return_value={"version": {"number": "8.17.4"}}),
    )
    with pytest.raises(ValueError, match="original mismatch"), pack_lab._node():
        raise ValueError("original mismatch")
    assert signal.getsignal(signal.SIGTERM) is prev_handler
    assert calls[0][0] == "create" and "--name" in calls[0]
    name_idx = calls[0].index("--name") + 1
    assert calls[0][name_idx].startswith("hecate-pack-lab-")
    assert calls[-1] == ("rm", "-f", "-v", "cid-123")


# --- R10: honest tuning/holdout/BAS reporting --------------------------------


def test_r10_serialize_tuning_attempts_marks_matching_final_rule():
    tuning = SimpleNamespace(
        final_rule=GOOD_RULE,
        history=[
            SimpleNamespace(
                iteration=1, rule_yaml=GOOD_RULE, metrics=None, actions_taken=["narrow"]
            ),
            SimpleNamespace(
                iteration=2, rule_yaml=BROAD_RULE, metrics=None, actions_taken=["revert"]
            ),
        ],
    )
    attempts = _serialize_tuning_attempts(tuning, "accepted")
    assert attempts[0]["outcome"] == "accepted"
    assert attempts[1]["outcome"] == "no_improvement"


def test_r10_holdout_failed_replay_result_uses_full_counts():
    positive = [{"Image": "/usr/bin/curl", "CommandLine": f"curl /tmp/p-{i}"} for i in range(2)]
    benign = [{"Image": "/usr/bin/curl", "CommandLine": f"curl /opt/a-{i}"} for i in range(2)]
    tuner = MagicMock()
    tuner.tune.return_value = SimpleNamespace(
        final_rule=GOOD_RULE.replace("/tmp/payload-", "/tmp/p-0")
    )
    outcome = replay_rule(BROAD_RULE, positive, benign, tuner)
    assert outcome.status == "holdout_failed"
    assert outcome.true_positives == 2
    assert outcome.false_positives == 2


def test_r10_hunt_writer_and_bas_live_status_reporting(sample_hypothesis):
    req = DraftHuntRequest(
        hunt_id="H-0010",
        generated_at=datetime.now(UTC),
        hypothesis=sample_hypothesis,
        threat_intel="fixture",
        sigma_rules=[
            {
                "title": "err",
                "rule_yaml": GOOD_RULE,
                "purple_team": {
                    "status": "error",
                    "matched": False,
                    "holdout": {"status": "error"},
                },
            }
        ],
        bas_verification={"status": "simulation_no_match", "provider": "caldera"},
    )
    md = render_draft(req)
    assert "none of a small benign sample" not in md
    assert "1 errored during replay" in md
    assert "bas_live: false" in md

    req_err = DraftHuntRequest(
        hunt_id="H-0011",
        generated_at=datetime.now(UTC),
        hypothesis=sample_hypothesis,
        threat_intel="fixture",
        bas_verification={"status": "error", "provider": "caldera"},
    )
    assert "bas_live: false" in render_draft(req_err)


def test_r10_bas_mock_fallback_clears_bas_validated_and_logs_simulation_status(tmp_path):
    mock_det = SimpleNamespace(
        provider="mock",
        success=True,
        duration_seconds=0.1,
        telemetry_signatures=[{"Image": "/usr/bin/curl"}],
        raw_details={"mock_fallback": True},
    )
    mock_v = SimpleNamespace(
        status=SimpleNamespace(value="verified_true_positive"),
        rule_triggered=True,
        telemetry_arrived=True,
        matched_events_count=1,
        to_dict=lambda: {
            "status": "verified_true_positive",
            "rule_triggered": True,
            "telemetry_arrived": True,
            "matched_events_count": 1,
        },
        summary=lambda: "verified_true_positive",
    )
    orch = SimpleNamespace(
        settings=Settings(_env_file=None, hecate_workspace=tmp_path, bas_mode="mock"),
        trail=MagicMock(elapsed=1.0),
    )
    req = DraftHuntRequest(
        hunt_id="H-0012",
        generated_at=datetime.now(UTC),
        hypothesis=HypothesisResult(hypothesis="t", techniques=["T1059"]),
        threat_intel="t",
        platforms=["linux"],
    )
    rules = [{"rule_yaml": GOOD_RULE, "techniques": ["T1059"], "bas_validated": True}]
    fake_provider = MagicMock(name="mock")
    fake_provider.name = "mock"
    fake_provider.detonate.return_value = mock_det
    with (
        patch("hecate_runner.bas.get_bas_provider", return_value=fake_provider),
        patch("hecate_runner.bas.verifier.DetectionVerifier") as verifier_cls,
    ):
        verifier_cls.return_value.verify_detonation.return_value = mock_v
        run_bas_validation(orch, req, rules, tmp_path, SimpleNamespace(metadata={}))
    assert rules[0]["bas_validated"] is False
    assert req.bas_verification["status"] == "simulation_match"
    logged_args = orch.trail.step.call_args.args
    assert "simulation_match" in logged_args
    assert "verified_true_positive" not in logged_args


# --- R11: _defang_prose_iocs leaves frontmatter and allowlisted links intact -


def test_r11_defang_skips_frontmatter_and_allowlisted_links(sample_hypothesis):
    text = (
        "See [ATT&CK](https://attack.mitre.org/techniques/T1059/), "
        "[CISA](https://www.cisa.gov/advisory), "
        "[MS](https://learn.microsoft.com/en-us/doc) and evil.example.\n"
        "[ref]: https://attack.mitre.org/techniques/T1059/\n"
    )
    defanged = _defang_prose_iocs(
        text, {"attack.mitre.org", "www.cisa.gov", "learn.microsoft.com", "evil.example"}
    )
    assert "https://attack.mitre.org/techniques/T1059/" in defanged
    assert "https://www.cisa.gov/advisory" in defanged
    assert "https://learn.microsoft.com/en-us/doc" in defanged
    assert "[ref]: https://attack.mitre.org/techniques/T1059/" in defanged
    assert "evil[.]example" in defanged

    sample_hypothesis.hypothesis = f"{sample_hypothesis.hypothesis} https://evil.example/ref"
    req = DraftHuntRequest(
        hunt_id="H-0011",
        generated_at=datetime(2026, 7, 4, tzinfo=UTC),
        hypothesis=sample_hypothesis,
        threat_intel="Visited https://evil.example/c2",
    )
    md = render_draft(req)
    frontmatter = md.split("---", 2)[1]
    body = md.split("---", 2)[2]
    assert "https://evil.example/ref" in frontmatter
    assert "hxxps://evil[.]example/ref" not in frontmatter
    assert "hxxps://evil[.]example/ref" in body
    assert "hxxps://evil[.]example/c2" in body


def test_r12_wheel_force_include_covers_runtime_files():
    import tomllib

    repo = Path(__file__).resolve().parents[1]
    pyproject = tomllib.loads((repo / "pyproject.toml").read_text(encoding="utf-8"))
    force_include = pyproject["tool"]["hatch"]["build"]["targets"]["wheel"]["force-include"]
    targets = set(force_include.values())
    for name in pack_generation.RUNTIME:
        assert f"hecate_runner/pack_data/{name}" in targets
    for src in force_include:
        assert (repo / src).is_file()


# --- R14, R16, R17, R18: pack_generation & report_input ----------------------


def test_r14_r17_r18_pack_generation_guards_and_zip_mode(tmp_path):
    briefs = tmp_path / "briefs"
    briefs.mkdir()
    link = tmp_path / "link_briefs"
    link.symlink_to(briefs)
    with pytest.raises(ValueError, match="regular directory"):
        pack_generation.build(link)

    out = tmp_path / "out.zip"
    res = runner.invoke(
        app,
        [
            "generate-pack",
            str(briefs),
            str(out),
            "--telemetry",
            str(INVENTORY),
            "--reports",
        ],
    )
    assert res.exit_code == 2

    broken = tmp_path / "broken.zip"
    broken.symlink_to(tmp_path / "does-not-exist.zip")
    with patch.object(pack_generation, "build") as build_mock:
        res_sym = runner.invoke(app, ["generate-pack", str(briefs), str(broken)])
    assert res_sym.exit_code == 1
    build_mock.assert_not_called()

    raw = pack_generation.review_archive({"a.txt": b"hi"})
    with zipfile.ZipFile(pack_generation.io.BytesIO(raw)) as z:
        assert all((info.external_attr >> 16) == 0o600 for info in z.infolist())

    target = tmp_path / "interrupt.zip"
    with patch("os.fdopen") as fdopen_mock:
        stream = MagicMock()
        stream.write.side_effect = KeyboardInterrupt()
        fdopen_mock.return_value.__enter__.return_value = stream
        with pytest.raises(KeyboardInterrupt):
            pack_generation.save_review(target, b"data")
        fd = fdopen_mock.call_args.args[0]
        import os

        os.close(fd)
    assert not target.exists()


def test_r16_read_report_rejects_symlink_and_oversized_fd(tmp_path):
    f = tmp_path / "big.txt"
    f.write_bytes(b"a" * 70000)
    with pytest.raises(ValueError):
        read_report(f, reports=False)
    link = tmp_path / "sym.txt"
    link.symlink_to(f)
    with pytest.raises(ValueError):
        read_report(link, reports=True)


# --- R19 & R20: Endpoint telemetry, trailing-dot URL, sequence status --------


def test_r19_endpoint_platform_renders_os_agnostic_prerequisites(sample_hypothesis):
    req = DraftHuntRequest(
        hunt_id="H-0019",
        generated_at=datetime.now(UTC),
        hypothesis=sample_hypothesis,
        threat_intel="sha256 only",
        platforms=["Endpoint"],
    )
    md = render_draft(req)
    assert "Endpoint Telemetry (OS-agnostic)" in md
    assert "Windows Audit Policies" not in md


def test_r20_attack_reference_trailing_dot_and_sequence_generation_report(tmp_path):
    assert is_attack_reference("https://attack.mitre.org./techniques/T1059/001/")
    assert is_attack_reference("https://ATTACK.MITRE.ORG./techniques/T1059/")

    orch = Orchestrator(
        settings=Settings(_env_file=None, hecate_workspace=tmp_path),
        hecate=MagicMock(),
        cti_provider=MagicMock(),
    )
    req = DraftHuntRequest(
        hunt_id="H-0020",
        generated_at=datetime.now(UTC),
        hypothesis=HypothesisResult(hypothesis="seq"),
        threat_intel="seq",
        sigma_rules=[
            {
                "_transpile": {
                    "elastic_eql": SimpleNamespace(success=True, query="process where true")
                },
                "purple_team": {
                    "replay_events": 2,
                    "status": "self_consistent",
                    "holdout": {"status": "unavailable"},
                },
            }
        ],
        behavior_review={"summary": {"sequences": 1}, "gaps": []},
    )
    report = orch._generation_report(req)
    assert report.status == "partially_tested"
    assert report.sequences == 1
    assert "sequence" in report.reason.lower()
