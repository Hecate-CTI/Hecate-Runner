"""Separate SIEM search matches from correlated, authoritative alert firings."""

from __future__ import annotations

import contextlib
import json
import logging
import time
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from uuid import uuid4

import httpx
from hecate_agent.core.atomic_write import atomic_write_text

from hecate_runner.bas.approved import confirms_technique, resolve_fidelity_scope
from hecate_runner.bas.base import DetonationResult
from hecate_runner.bas.forwarder import (
    forward_events_to_elastic,
    forward_events_to_splunk,
    splunk_settings,
)
from hecate_runner.bas.siem_adapters import (
    LAB_DEFAULT_WAIT_SEC,
    LAB_MAX_ATTEMPTS,
    LiveEvidence,
    LiveRequest,
    PollingLimits,
    VerificationAdapter,
)
from hecate_runner.bas.siem_elastic import ElasticVerificationAdapter
from hecate_runner.bas.siem_splunk import SplunkVerificationAdapter
from hecate_runner.private_data import shared_read_mode
from hecate_runner.siem_history import record_detection_validation

log = logging.getLogger(__name__)


@dataclass
class SiemAlertVerificationResult:
    """Detailed outcome of closed-loop live SIEM alert verification and latency measurement."""

    hunt_id: str
    technique_id: str
    ability_id: str
    bas_provider: str
    siem_backend: str
    status: str  # "verified_true_positive", "detection_miss", "telemetry_missing", "error"
    rule_triggered: bool
    telemetry_arrived: bool
    detection_latency_sec: float | None
    detonation_time_utc: str
    alert_time_utc: str
    matched_events_count: int
    query_used: str
    search_job_id: str = ""
    siem_alert_fired: bool = False
    cleanup_success: bool = False
    query_match_latency_sec: float | None = None
    fidelity_scope: str = "behavioral"
    verification_scope: str = "siem_query"
    alert_search_id: str = ""
    alert_name: str = ""
    run_id: str = ""
    alert_evidence: dict[str, Any] = field(default_factory=dict)
    sample_events: list[dict[str, Any]] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    tuning_suggestion: dict[str, Any] | None = None
    verified_at: str = field(default_factory=lambda: datetime.now(UTC).isoformat())

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class SiemAlertVerifier:
    """Executes closed-loop detection validation against live SIEM search jobs API."""

    def __init__(
        self,
        workspace: Path,
        poll_interval_sec: float = 0.25,
        max_wait_sec: float = 20.0,
    ) -> None:
        self.workspace = workspace
        self.poll_interval_sec = poll_interval_sec
        self.max_wait_sec = max_wait_sec

    def _adapter(self, target: str, env: dict[str, str]) -> VerificationAdapter | None:
        if target == "elastic":
            return ElasticVerificationAdapter(self.workspace, env, forward_events_to_elastic)
        if target == "splunk":
            return SplunkVerificationAdapter(self.workspace, env, forward_events_to_splunk)
        return None

    @staticmethod
    def _run_elastic_eql_search(
        client: httpx.Client, **kwargs: Any
    ) -> tuple[list[dict[str, Any]], str]:
        """Compatibility wrapper for the Elastic adapter's bounded EQL request."""
        result = ElasticVerificationAdapter.search(client, **kwargs)
        return result.events, result.search_id

    @staticmethod
    def _normalize_siem_target(siem_target: str) -> str:
        raw = (siem_target or "splunk").strip().lower()
        if raw in {"splunk", "splunk_spl"}:
            return "splunk"
        if raw in {"elastic", "elastic_eql", "elasticsearch"}:
            return "elastic"
        return raw

    @staticmethod
    def _companion_suffix(siem_target: str) -> str:
        return ".eql" if siem_target == "elastic" else ".spl"

    def resolve_candidate_rule(
        self,
        hunt_id: str,
        technique_id: str | None = None,
        *,
        siem_target: str = "splunk",
    ) -> tuple[str, str, str]:
        """Locate candidate native query, source filename, and companion Sigma rule YAML.

        Uses the same behavioral ranking as ``bas-synthesize`` so lab proof and
        synthesize exercise one primary rule (not alphabetical first file).

        Returns:
            Tuple of (query_string, source_file_name, sigma_yaml_content)
        """
        from hecate_runner.bas.rule_selection import select_primary_sigma_rule

        target_backend = self._normalize_siem_target(siem_target)
        suffix = self._companion_suffix(target_backend)

        query_dir = self.workspace / "queries" / hunt_id
        if not query_dir.is_dir():
            return "", "", ""
        selected = select_primary_sigma_rule(
            query_dir, technique_id=technique_id, query_suffix=suffix
        )
        if selected is not None:
            return selected.native_query, selected.name, selected.yaml_text
        # Native-only rules can be searched, but cannot support a Sigma probe.
        for native in sorted(query_dir.glob(f"*{suffix}")):
            if "incremental" in native.name.lower():
                continue
            if technique_id and not any(
                name in native.stem.lower()
                for name in (
                    technique_id.lower(),
                    technique_id.lower().replace(".", "_"),
                    technique_id.lower().replace(".", ""),
                )
            ):
                continue
            try:
                return native.read_text(encoding="utf-8").strip(), native.name, ""
            except OSError:
                continue
        return "", "", ""

    def resolve_candidate_query(
        self,
        hunt_id: str,
        technique_id: str | None = None,
        *,
        siem_target: str = "splunk",
    ) -> tuple[str, str]:
        """Locate the most relevant candidate native query for a hunt and technique.

        Returns:
            Tuple of (query_string, source_file_name)
        """
        query_str, filename, _ = self.resolve_candidate_rule(
            hunt_id, technique_id, siem_target=siem_target
        )
        return query_str, filename

    def _normalize_spl_query(self, raw_query: str, *, index: str | None = None) -> str:
        return SplunkVerificationAdapter(
            self.workspace, {}, forward_events_to_splunk
        ).normalize_query(raw_query, index=index)

    def _force_lab_index(self, raw_query: str, lab_index: str) -> str:
        return SplunkVerificationAdapter(self.workspace, {}, forward_events_to_splunk).lab_query(
            raw_query, lab_index
        )

    @staticmethod
    def _parse_detonation_window(
        detonation: DetonationResult,
    ) -> tuple[datetime | None, datetime | None, str]:
        try:
            started = datetime.fromisoformat(str(detonation.start_time_utc).replace("Z", "+00:00"))
            if started.tzinfo is None:
                started = started.replace(tzinfo=UTC)
            started = started.astimezone(UTC)
            ended = datetime.fromisoformat(str(detonation.end_time_utc).replace("Z", "+00:00"))
            if ended.tzinfo is None:
                ended = ended.replace(tzinfo=UTC)
            ended = ended.astimezone(UTC)
            return started, ended, ""
        except (ValueError, TypeError, AttributeError):
            return (
                None,
                None,
                "Invalid detonation wall-clock timestamp; using the last two minutes.",
            )

    @staticmethod
    def _expected_deployed_ids(
        deploy_target: str,
        hunt_id: str,
        disk_query: str,
        query_source: str,
        resolved_yaml: str,
    ) -> list[str]:
        if not (disk_query and resolved_yaml):
            return []
        import yaml
        from hecate_agent.core.query_deployer import QueryDeployer

        rule = yaml.safe_load(resolved_yaml)
        if not isinstance(rule, dict) or not rule.get("title"):
            return []
        # Automatic generation uses the Sigma title; manual deployment
        # and reconciliation use the humanized filename. Both identify
        # this exact on-disk query through the deployer's query hash.
        file_title = Path(query_source).stem.replace("__", " - ").replace("_", " ").title()
        return list(
            dict.fromkeys(
                QueryDeployer.compute_remote_id(deploy_target, hunt_id, title, disk_query)
                for title in (str(rule["title"]), file_title)
            )
        )

    def verify_detonation_alert(
        self,
        detonation: DetonationResult,
        hunt_id: str,
        candidate_query: str | None = None,
        siem_target: str = "splunk",
        timeout_sec: float | None = None,
        forward_telemetry: bool = True,
        t0_detonate: float | None = None,
        raw_events: list[dict[str, Any]] | None = None,
        fidelity_scope: str | None = None,
    ) -> SiemAlertVerificationResult:
        """Measure True Positive Detection Latency and verify SIEM alert generation.

        Args:
            detonation: Output of adversary emulation detonation.
            hunt_id: Hunt ID under validation.
            candidate_query: Candidate detection query (or resolved automatically).
            siem_target: Target SIEM backend ('splunk', 'elastic', or 'mock').
            timeout_sec: Maximum wait time for live SIEM alert polling.
            forward_telemetry: Whether to ship BAS events into SIEM receiver.
            t0_detonate: Start timestamp for detection latency measurement (perf_counter).
        """
        t0 = t0_detonate if t0_detonate is not None else time.perf_counter()
        max_wait = timeout_sec or self.max_wait_sec
        target = self._normalize_siem_target(siem_target)
        env = splunk_settings(self.workspace)
        adapter = self._adapter(target, env)
        technique_id = detonation.technique_id or "UNKNOWN"
        telemetry = list(
            raw_events if raw_events is not None else detonation.telemetry_signatures or []
        )
        disk_query, query_source, sigma_yaml = self.resolve_candidate_rule(
            hunt_id, technique_id, siem_target=target
        )
        query = candidate_query or disk_query
        if not query:
            from hecate_runner.bas.approved import APPROVED_PROCEDURES

            proc = APPROVED_PROCEDURES.get(technique_id)
            if proc and proc.argv:
                query_source = "approved_procedure"
                dialect = adapter or SplunkVerificationAdapter(
                    self.workspace, env, forward_events_to_splunk
                )
                query = dialect.procedure_query(proc.command, proc.argv[0])

        result = SiemAlertVerificationResult(
            hunt_id=hunt_id,
            technique_id=technique_id,
            ability_id=detonation.ability_id or "",
            bas_provider=detonation.provider,
            siem_backend=siem_target,
            status="error",
            rule_triggered=False,
            telemetry_arrived=bool(telemetry),
            detection_latency_sec=None,
            detonation_time_utc=detonation.end_time_utc or datetime.now(UTC).isoformat(),
            alert_time_utc="",
            matched_events_count=0,
            query_used=query,
            fidelity_scope=resolve_fidelity_scope(detonation, fidelity_scope),
            notes=[f"Candidate query from {query_source}: {query}"],
        )
        if target == "mock" or detonation.provider == "mock":
            can_simulate = bool(sigma_yaml) and (
                not candidate_query or candidate_query == disk_query
            )
            self._verify_simulation(result, detonation.success, telemetry, sigma_yaml, can_simulate)
        elif adapter is None:
            result.notes.append(
                f"SIEM target '{siem_target}' is not supported for closed-loop verification."
            )
        elif not adapter.configured:
            result.siem_backend = target
            result.status = "unconfigured_credentials"
            result.notes.append(
                f"SIEM target is '{siem_target}' but {adapter.credential_names} are not configured; "
                "refusing silent mock fallback."
            )
        elif not query or not detonation.success or not detonation.cleanup_success:
            result.telemetry_arrived = False
            if not detonation.success:
                result.status = "detonation_failed"
            elif detonation.cleanup_success:
                result.status = "detection_unavailable"
        else:
            result.siem_backend = target
            result.run_id = uuid4().hex
            telemetry = [
                {**event, "hecate_bas_run_id": result.run_id, "hecate_hunt_id": hunt_id}
                for event in telemetry
                if event.get("data_source") not in {"caldera_link", "cloud_control_plane"}
                and event.get("sensor") != "lab_file_delta"
            ]
            result.telemetry_arrived = bool(telemetry)
            started, ended, note = self._parse_detonation_window(detonation)
            if note:
                result.notes.append(note)
            expected_names = (
                self._expected_deployed_ids(
                    adapter.deploy_target, hunt_id, disk_query, query_source, sigma_yaml
                )
                if query == disk_query
                else []
            )
            evidence = adapter.verify_live(
                LiveRequest(
                    hunt_id=hunt_id,
                    run_id=result.run_id,
                    query=query,
                    deployed_query=disk_query,
                    expected_names=expected_names,
                    started=started,
                    ended=ended,
                    events=telemetry,
                    forward_telemetry=forward_telemetry,
                    detonation_clock=t0,
                ),
                PollingLimits(max_wait, self.poll_interval_sec),
                result.notes,
            )
            self._apply_live_evidence(result, evidence, detonation.cleanup_success)

        self._suggest_tuning(result, telemetry)
        self._persist_result(result)
        return result

    @staticmethod
    def _apply_live_evidence(
        result: SiemAlertVerificationResult,
        evidence: LiveEvidence,
        cleanup_success: bool,
    ) -> None:
        if evidence.client_init_failed:
            # Preserve the early error record used before a backend starts polling.
            result.run_id = ""
            return

        result.cleanup_success = cleanup_success
        result.query_used = evidence.query
        result.query_match_latency_sec = evidence.query_latency_sec
        result.search_job_id = evidence.search.search_id
        result.sample_events = evidence.search.events[:3]
        proof = evidence.proof
        result.matched_events_count = max(len(evidence.search.events), int(proof is not None))
        if evidence.error:
            result.status = "error"
        elif proof:
            result.status = "verified_true_positive"
        elif evidence.search.events:
            result.status = "query_match"
        elif result.telemetry_arrived:
            result.status = "detection_miss"
        else:
            result.status = "telemetry_missing"

        if proof:
            result.siem_alert_fired = True
            result.alert_search_id = proof.sid
            result.alert_name = proof.name
            result.alert_evidence = proof.event
            result.detection_latency_sec = proof.latency_sec
            result.alert_time_utc = proof.triggered_at
            result.verification_scope = "siem_alert"
        result.rule_triggered = result.status in {"verified_true_positive", "query_match"}
        if result.fidelity_scope != "behavioral":
            result.verification_scope = "smoke_check"
            if result.rule_triggered:
                result.status = "smoke_check_match"
                result.notes.append(
                    "Smoke check evidence does not validate the attack technique, even if a SIEM alert fired."
                )

    @staticmethod
    def _verify_simulation(
        result: SiemAlertVerificationResult,
        detonation_success: bool,
        telemetry: list[dict[str, Any]],
        sigma_yaml: str,
        can_simulate: bool,
    ) -> None:
        matched_events: list[dict[str, Any]] = []
        eval_errors: list[str] = []
        if can_simulate and telemetry:
            try:
                from hecate_agent.core.sigma_evaluator import SigmaEvaluator

                report = SigmaEvaluator.evaluate_rule(sigma_yaml, telemetry, [])
                eval_errors = [
                    str(err) for err in (getattr(report, "errors", None) or []) if str(err)
                ]
                if not eval_errors:
                    matched_events = list(getattr(report, "triggering_events", None) or [])
                    if not matched_events and report.true_positives > 0:
                        matched_events = [
                            event
                            for event in telemetry
                            if SigmaEvaluator.evaluate_rule(sigma_yaml, [event], []).true_positives
                            > 0
                        ]
            except Exception as exc:
                result.notes.append(f"Sigma AST evaluation warning in mock mode: {exc}")

        result.siem_backend = "mock"
        result.verification_scope = "synthetic_sigma_logic"
        result.matched_events_count = len(matched_events)
        result.sample_events = (matched_events or telemetry)[:1]
        result.rule_triggered = bool(matched_events and detonation_success and telemetry)
        if not can_simulate:
            result.status = "simulation_unsupported"
            result.notes.append(
                "Native query semantics cannot be verified by the offline Sigma evaluator."
            )
        elif eval_errors:
            result.status = "simulation_unsupported"
            result.notes.append(
                "Offline Sigma evaluator rejected unsupported rule semantics: "
                + "; ".join(eval_errors)
            )
        elif result.rule_triggered:
            result.status = "simulation_match"
        else:
            result.status = "detection_miss" if telemetry else "telemetry_missing"
        result.notes.append(
            f"Mock SIEM provider: Sigma probe against {len(telemetry)} telemetry event(s); "
            f"matched={len(matched_events)} (AST logic probe, not live SIEM alert)."
        )

    def _suggest_tuning(
        self,
        result: SiemAlertVerificationResult,
        telemetry: list[dict[str, Any]],
    ) -> None:
        if result.status != "detection_miss" or not telemetry or not result.hunt_id:
            return
        try:
            from hecate_runner.rule_tuner import RuleTuner

            suggestion = RuleTuner(self.workspace).auto_tune_from_miss(
                result.hunt_id, telemetry, apply=False
            )
            if suggestion.ok:
                result.tuning_suggestion = {
                    "action_summary": suggestion.action_summary,
                    "diff": suggestion.diff,
                    "new_rule_yaml": suggestion.new_rule_yaml,
                }
                result.notes.append(f"Auto-tuning suggestion: {suggestion.action_summary}")
        except Exception as exc:
            log.debug("Auto-tuning suggestion generation failed: %s", exc)

    def verify_synthetic_lab_query(
        self,
        hunt_id: str,
        *,
        technique_id: str | None = None,
        max_wait_sec: float | None = None,
        index: str | None = None,
        spl_query: str | None = None,
        query: str | None = None,
        siem_target: str = "splunk",
        rule_name: str | None = None,
        settle_sec: float = 1.5,
        max_attempts: int = 3,
    ) -> dict[str, Any]:
        """Poll the synthetic lab index for query matches."""
        target = self._normalize_siem_target(siem_target)
        adapter = self._adapter(target, splunk_settings(self.workspace))
        explicit_query = query if query is not None else spl_query
        if explicit_query is not None:
            disk_query = explicit_query.strip()
            query_source = rule_name or "(explicit)"
        else:
            disk_query, query_source, _ = self.resolve_candidate_rule(
                hunt_id, technique_id, siem_target=target
            )

        notes: list[str] = []
        result: dict[str, Any] = {
            "ok": False,
            "status": "error",
            "rule": query_source,
            "index": index or "",
            "matched": 0,
            "query": disk_query,
            "notes": notes,
        }
        if adapter is None:
            notes.append(
                f"SIEM target '{siem_target}' is not supported for synthetic lab verification."
            )
            return result

        lab_index = index or adapter.synthetic_index()
        result["index"] = lab_index
        if not disk_query:
            result["status"] = f"no_companion_{adapter.suffix[1:]}"
            notes.append(
                f"Primary rule {query_source or '(none)'} has no companion {adapter.suffix} to search."
            )
            return result
        if not adapter.configured:
            result["status"] = "unconfigured_credentials"
            notes.append(adapter.lab_credentials_note)
            return result

        native_query = adapter.lab_query(disk_query, lab_index)
        result["query"] = native_query
        limits = PollingLimits(
            wait_sec=(
                max_wait_sec
                if max_wait_sec is not None
                else min(self.max_wait_sec, LAB_DEFAULT_WAIT_SEC)
            ),
            interval_sec=self.poll_interval_sec,
            attempts=max(1, min(max_attempts, LAB_MAX_ATTEMPTS)),
        )
        notes.append(
            f"{adapter.lab_search_label} against index={lab_index} using {query_source} "
            f"(settle={settle_sec:.1f}s, max_attempts={limits.attempts})"
        )
        try:
            evidence = adapter.verify_lab(native_query, lab_index, limits, settle_sec, notes)
        except Exception as exc:
            notes.append(f"{adapter.lab_error_label}: {exc}")
        else:
            ok = bool(evidence.events)
            result.update(
                ok=ok,
                status="lab_query_match" if ok else "lab_detection_miss",
                matched=len(evidence.events),
                search_job_id=evidence.search_id,
            )
        return result

    def _persist_result(self, res: SiemAlertVerificationResult) -> None:
        """Persist verification provenance into SQLite drift history and durable BAS runs."""
        # 1. SQLite drift history
        try:
            record_detection_validation(
                workspace=self.workspace,
                hunt_id=res.hunt_id,
                technique_id=res.technique_id,
                ability_id=res.ability_id,
                bas_provider=res.bas_provider,
                siem_backend=res.siem_backend,
                status=res.status,
                rule_triggered=res.rule_triggered,
                telemetry_arrived=res.telemetry_arrived,
                detection_latency_sec=res.detection_latency_sec,
                matched_events_count=res.matched_events_count,
                query_used=res.query_used,
                search_job_id=res.search_job_id,
                detonation_time_utc=res.detonation_time_utc,
                notes="; ".join(res.notes),
                siem_alert_fired=res.siem_alert_fired,
                query_match_latency_sec=res.query_match_latency_sec,
                alert_search_id=res.alert_search_id,
                alert_name=res.alert_name,
                alert_time_utc=res.alert_time_utc,
            )
        except Exception as db_exc:
            log.warning("Could not persist detection validation into SQLite: %s", db_exc)

        # 2. Durable BAS run JSON for TUI monitor
        try:
            run_id = res.run_id or uuid4().hex
            run_data = res.to_dict()
            run_data["run_id"] = run_id
            run_data["duration_seconds"] = res.detection_latency_sec or 0.0

            root = self.workspace / ".hecate" / "bas"
            root.mkdir(parents=True, exist_ok=True)
            runs_dir = root / "runs"
            runs_dir.mkdir(parents=True, exist_ok=True)
            mode = shared_read_mode(root)

            atomic_write_text(
                runs_dir / f"{run_id}.json",
                json.dumps(run_data, indent=2),
                mode=mode,
            )

            # Update state.json
            state_file = root / "state.json"
            state_data: dict[str, Any] = {}
            if state_file.exists():
                with contextlib.suppress(Exception):
                    state_data = json.loads(state_file.read_text(encoding="utf-8"))

            if not state_data.get("last_alert_search_id"):
                for key in (
                    "last_detection_latency_sec",
                    "last_verified_hunt",
                    "last_verified_technique",
                ):
                    state_data.pop(key, None)
            if res.siem_alert_fired and confirms_technique(res.to_dict()):
                state_data.update(
                    {
                        "last_verified_hunt": res.hunt_id,
                        "last_verified_technique": res.technique_id,
                        "last_detection_latency_sec": res.detection_latency_sec,
                        "last_alert_search_id": res.alert_search_id,
                        "last_alert_name": res.alert_name,
                    }
                )
            state_data.update(
                {
                    "last_status": res.status,
                    "last_reason": "; ".join(res.notes[:2]),
                    "updated_at": res.verified_at,
                    "last_siem_backend": res.siem_backend,
                    "last_checked_hunt": res.hunt_id,
                    "last_checked_technique": res.technique_id,
                    "last_query_match_latency_sec": res.query_match_latency_sec,
                    "last_search_job_id": res.search_job_id,
                }
            )
            atomic_write_text(state_file, json.dumps(state_data, indent=2), mode=mode)

        except Exception as file_exc:
            log.warning("Could not persist BAS run record: %s", file_exc)

        # 3. Hunt catalog frontmatter (TPs / miss counts / bas_* fidelity fields)
        if res.hunt_id:
            try:
                from hecate_runner.catalog_feedback import record_siem_verification_feedback

                record_siem_verification_feedback(
                    self.workspace,
                    res,
                    increment_outcomes=True,
                )
            except Exception as cat_exc:
                log.warning("Could not write SIEM verification into hunt catalog: %s", cat_exc)
