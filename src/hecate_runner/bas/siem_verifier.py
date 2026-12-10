"""Separate SIEM search matches from correlated, authoritative alert firings."""

from __future__ import annotations

import contextlib
import json
import logging
import time
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from urllib.parse import quote
from uuid import uuid4

import httpx
from hecate_agent.core.atomic_write import atomic_write_text
from hecate_agent.core.splunk_credentials import splunk_token as splunk_role_token

from hecate_runner.bas.approved import confirms_technique, resolve_fidelity_scope
from hecate_runner.bas.base import DetonationResult
from hecate_runner.bas.forwarder import (
    elastic_ingest_index,
    forward_events_to_elastic,
    forward_events_to_splunk,
    resolve_elastic_verify_ssl,
    resolve_splunk_verify_ssl,
    splunk_settings,
    synthetic_elastic_index,
    synthetic_splunk_index,
)
from hecate_runner.private_data import shared_read_mode
from hecate_runner.siem_drift import record_detection_validation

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
        """Normalize transpiled SPL query so it executes against raw JSON index events."""
        if index and index not in {"*", ""}:
            # Lab callers that pin an index go through the force-rewrite path.
            return self._force_lab_index(raw_query, index)
        clean = raw_query.strip()
        if clean.startswith("search "):
            clean = clean[7:].strip()

        # Normalize escaped backslashes for Splunk string literals
        clean = clean.replace("*\\\\", "*").replace("*\\", "*")

        if not clean.startswith("index=") and not clean.startswith("|"):
            return f"index=* | spath | search {clean}"
        return clean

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

    @staticmethod
    def _run_elastic_eql_search(
        client: httpx.Client,
        *,
        elastic_url: str,
        api_key: str,
        search_index: str,
        query: str,
        timestamp_field: str,
        start_dt: datetime,
        end_dt: datetime,
        limit: int = 25,
        timeout_sec: int = 15,
    ) -> tuple[list[dict[str, Any]], str]:
        base_url = elastic_url.strip().rstrip("/")
        clean_index = quote(search_index.strip(), safe=",*:-_.")
        endpoint = f"{base_url}/{clean_index}/_eql/search"
        clean_q = query.strip()
        # The request size bounds results. Appending a pipe changes semantics
        # and is invalid for EQL sample queries.
        eql_query = clean_q
        ts_field = (timestamp_field or "@timestamp").strip() or "@timestamp"
        body = {
            "query": eql_query,
            "size": limit,
            "timestamp_field": ts_field,
            "filter": {
                "range": {
                    ts_field: {
                        "gte": start_dt.isoformat(),
                        "lte": end_dt.isoformat(),
                    }
                }
            },
            "wait_for_completion_timeout": f"{max(1, timeout_sec - 2)}s",
            "keep_on_completion": False,
        }
        headers = {
            "Authorization": f"ApiKey {api_key}",
            "Content-Type": "application/json",
        }
        resp = client.post(
            endpoint,
            headers=headers,
            json=body,
        )
        resp.raise_for_status()
        data = resp.json()
        if not isinstance(data, dict) or data.get("error") is not None:
            raise ValueError("Elastic EQL search returned an error response")
        if data.get("is_running") or data.get("is_partial") or data.get("timed_out"):
            search_id = data.get("id")
            if search_id:
                with contextlib.suppress(httpx.HTTPError):
                    client.delete(
                        f"{base_url}/_eql/search/{quote(str(search_id), safe='')}",
                        headers={"Authorization": f"ApiKey {api_key}"},
                    )
            raise ValueError("Elastic EQL search returned incomplete or timed-out results")
        if data.get("shard_failures"):
            raise ValueError("Elastic EQL search reported shard failures")
        hits = data.get("hits")
        if not isinstance(hits, dict):
            raise ValueError("Elastic EQL search returned no hits object")
        if ("sequences" in hits) == ("events" in hits):
            raise ValueError("Elastic EQL search returned missing or ambiguous matches")
        rows = hits.get("sequences") if "sequences" in hits else hits.get("events")
        if not isinstance(rows, list) or not all(isinstance(row, dict) for row in rows):
            raise ValueError("Elastic EQL search returned malformed hits")
        if "sequences" in hits and not all(isinstance(row.get("events"), list) for row in rows):
            raise ValueError("Elastic EQL search returned malformed sequences")
        search_id = str(data.get("id") or f"eql:{search_index.strip()}")
        return rows, search_id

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
        fidelity_scope = resolve_fidelity_scope(detonation, fidelity_scope)
        max_wait = timeout_sec or self.max_wait_sec
        t0 = t0_detonate if t0_detonate is not None else time.perf_counter()
        det_time_utc = detonation.end_time_utc or datetime.now(UTC).isoformat()
        technique_id = detonation.technique_id or "UNKNOWN"
        ability_id = detonation.ability_id or ""
        notes: list[str] = []
        target_backend = self._normalize_siem_target(siem_target)

        env = splunk_settings(self.workspace)

        # 1. Telemetry verification & forwarding
        telemetry_events = list(
            raw_events if raw_events is not None else detonation.telemetry_signatures or []
        )
        telemetry_arrived = len(telemetry_events) > 0
        # Resolve only the on-disk hunt detection. A custom native query is not
        # evaluated by the Sigma simulator unless it is the exact companion.
        disk_query, query_source, resolved_yaml = self.resolve_candidate_rule(
            hunt_id, technique_id, siem_target=target_backend
        )
        query_text = candidate_query or disk_query
        can_simulate = bool(resolved_yaml) and (
            not candidate_query or candidate_query == disk_query
        )
        if not query_text and technique_id:
            from hecate_runner.bas.approved import APPROVED_PROCEDURES

            proc = APPROVED_PROCEDURES.get(technique_id)
            if proc and proc.argv:
                query_source = "approved_procedure"
                if target_backend == "elastic":
                    cmd_escaped = proc.command.replace('"', '\\"')
                    argv0_escaped = proc.argv[0].replace('"', '\\"')
                    query_text = (
                        f'process where process.command_line:"*{cmd_escaped}*" '
                        f'or process.executable:"*{argv0_escaped}"'
                    )
                else:
                    cmd_escaped = proc.command.replace('"', '\\"')
                    query_text = f'CommandLine="*{cmd_escaped}*" OR Image="*{proc.argv[0]}*"'
        notes.append(f"Candidate query from {query_source}: {query_text}")

        # 3. Handle Mock / Offline Mode and credential validation
        splunk_host = env.get("SPLUNK_HOST") or env.get("SPLUNK_URL")
        splunk_token = splunk_role_token("read", env) or env.get("SPLUNK_PASSWORD")
        elastic_url = (env.get("ELASTIC_URL") or "").strip()
        elastic_api_key = (env.get("ELASTIC_API_KEY") or "").strip()
        is_mock = target_backend == "mock" or detonation.provider == "mock"

        if not is_mock and target_backend not in {"splunk", "elastic"}:
            notes.append(
                f"SIEM target '{siem_target}' is not supported for closed-loop verification."
            )
            result = SiemAlertVerificationResult(
                hunt_id=hunt_id,
                technique_id=technique_id,
                ability_id=ability_id,
                bas_provider=detonation.provider,
                fidelity_scope=fidelity_scope,
                siem_backend=siem_target,
                status="error",
                rule_triggered=False,
                telemetry_arrived=telemetry_arrived,
                detection_latency_sec=None,
                detonation_time_utc=det_time_utc,
                alert_time_utc="",
                matched_events_count=0,
                query_used=query_text,
                notes=notes,
            )
            self._persist_result(result)
            return result

        missing_creds_msg = ""
        if not is_mock:
            if target_backend == "splunk" and not (splunk_host and splunk_token):
                missing_creds_msg = (
                    f"SIEM target is '{siem_target}' but SPLUNK_HOST and SPLUNK_TOKEN are not configured; "
                    "refusing silent mock fallback."
                )
            elif target_backend == "elastic" and not (elastic_url and elastic_api_key):
                missing_creds_msg = (
                    f"SIEM target is '{siem_target}' but ELASTIC_URL and ELASTIC_API_KEY are not configured; "
                    "refusing silent mock fallback."
                )

        if missing_creds_msg:
            notes.append(missing_creds_msg)
            result = SiemAlertVerificationResult(
                hunt_id=hunt_id,
                technique_id=technique_id,
                ability_id=ability_id,
                bas_provider=detonation.provider,
                fidelity_scope=fidelity_scope,
                siem_backend=target_backend,
                status="unconfigured_credentials",
                rule_triggered=False,
                telemetry_arrived=telemetry_arrived,
                detection_latency_sec=None,
                detonation_time_utc=det_time_utc,
                alert_time_utc="",
                matched_events_count=0,
                query_used=query_text,
                notes=notes,
            )
            self._persist_result(result)
            return result

        if is_mock:
            matched_events: list[dict[str, Any]] = []
            eval_errors: list[str] = []

            # 1. If candidate Sigma YAML is available, evaluate via AST
            if can_simulate and telemetry_events:
                try:
                    from hecate_agent.core.sigma_evaluator import SigmaEvaluator

                    # Batch-evaluate once; prefer triggering_events over per-event re-eval.
                    report = SigmaEvaluator.evaluate_rule(resolved_yaml, telemetry_events, [])
                    eval_errors = [
                        str(err) for err in (getattr(report, "errors", None) or []) if str(err)
                    ]
                    if not eval_errors:
                        matched_events = list(getattr(report, "triggering_events", None) or [])
                        if not matched_events and report.true_positives > 0:
                            matched_events = [
                                ev
                                for ev in telemetry_events
                                if SigmaEvaluator.evaluate_rule(
                                    resolved_yaml, [ev], []
                                ).true_positives
                                > 0
                            ]
                except Exception as eval_exc:
                    notes.append(f"Sigma AST evaluation warning in mock mode: {eval_exc}")

            matched = len(matched_events)
            rule_triggered = matched > 0 and detonation.success and telemetry_arrived
            status = (
                "simulation_match"
                if rule_triggered
                else ("detection_miss" if telemetry_arrived else "telemetry_missing")
            )
            if not can_simulate:
                status = "simulation_unsupported"
                notes.append(
                    "Native query semantics cannot be verified by the offline Sigma evaluator."
                )
            elif eval_errors:
                status = "simulation_unsupported"
                notes.append(
                    "Offline Sigma evaluator rejected unsupported rule semantics: "
                    + "; ".join(eval_errors)
                )

            notes.append(
                f"Mock SIEM provider: Sigma probe against {len(telemetry_events)} telemetry event(s); "
                f"matched={matched} (AST logic probe, not live SIEM alert)."
            )

            tuning_suggestion = None
            if status == "detection_miss" and telemetry_events and hunt_id:
                try:
                    from hecate_runner.rule_tuner import RuleTuner

                    tuner = RuleTuner(self.workspace)
                    suggestion_res = tuner.auto_tune_from_miss(
                        hunt_id, telemetry_events, apply=False
                    )
                    if suggestion_res.ok:
                        tuning_suggestion = {
                            "action_summary": suggestion_res.action_summary,
                            "diff": suggestion_res.diff,
                            "new_rule_yaml": suggestion_res.new_rule_yaml,
                        }
                        notes.append(f"Auto-tuning suggestion: {suggestion_res.action_summary}")
                except Exception as tune_exc:
                    log.debug("Auto-tuning suggestion generation failed: %s", tune_exc)

            result = SiemAlertVerificationResult(
                hunt_id=hunt_id,
                technique_id=technique_id,
                ability_id=ability_id,
                bas_provider=detonation.provider,
                fidelity_scope=fidelity_scope,
                siem_backend="mock",
                verification_scope="synthetic_sigma_logic",
                status=status,
                rule_triggered=rule_triggered,
                telemetry_arrived=telemetry_arrived,
                detection_latency_sec=None,
                detonation_time_utc=det_time_utc,
                alert_time_utc="",
                matched_events_count=matched,
                query_used=query_text,
                search_job_id="",
                sample_events=matched_events[:1] if matched_events else telemetry_events[:1],
                notes=notes,
                tuning_suggestion=tuning_suggestion,
            )
            self._persist_result(result)
            return result

        if not query_text or not detonation.success or not detonation.cleanup_success:
            result = SiemAlertVerificationResult(
                hunt_id=hunt_id,
                technique_id=technique_id,
                ability_id=ability_id,
                bas_provider=detonation.provider,
                fidelity_scope=fidelity_scope,
                siem_backend=siem_target,
                status=(
                    "detonation_failed"
                    if not detonation.success
                    else "error"
                    if not detonation.cleanup_success
                    else "detection_unavailable"
                ),
                rule_triggered=False,
                telemetry_arrived=False,
                detection_latency_sec=None,
                detonation_time_utc=det_time_utc,
                alert_time_utc="",
                matched_events_count=0,
                query_used=query_text,
                notes=notes,
            )
            self._persist_result(result)
            return result
        run_id = uuid4().hex
        telemetry_events = [
            {**e, "hecate_bas_run_id": run_id, "hecate_hunt_id": hunt_id}
            for e in telemetry_events
            if e.get("data_source") not in {"caldera_link", "cloud_control_plane"}
            and e.get("sensor") != "lab_file_delta"
        ]
        telemetry_arrived = bool(telemetry_events)
        correlation_available = False

        deploy_target = "elastic_eql" if target_backend == "elastic" else "splunk_spl"
        expected_names = (
            self._expected_deployed_ids(
                deploy_target, hunt_id, disk_query, query_source, resolved_yaml
            )
            if query_text == disk_query
            else []
        )

        started, ended, ts_note = self._parse_detonation_window(detonation)
        if ts_note:
            notes.append(ts_note)

        if target_backend == "elastic":
            ingest_index = ""
            if telemetry_arrived and forward_telemetry:
                try:
                    ingest_index = elastic_ingest_index(self.workspace)
                    forwarded = forward_events_to_elastic(
                        telemetry_events, workspace=self.workspace
                    )
                    correlation_available = forwarded > 0
                    notes.append(f"Forwarded {forwarded} ECS event(s) to Elastic.")
                except Exception as exc:
                    notes.append(f"SIEM telemetry forwarding error: {exc}")

            if not correlation_available or not expected_names:
                notes.append(
                    "Alert firing cannot be correlated: a deployed hunt rule and forwarded run marker are required."
                )

            query_used = query_text.strip()
            raw_search_index = (env.get("ELASTIC_INDEX") or "").strip()
            if not raw_search_index:
                search_index = ingest_index or elastic_ingest_index(self.workspace)
            elif (
                ingest_index
                and "*" not in raw_search_index
                and ingest_index not in {part.strip() for part in raw_search_index.split(",")}
            ):
                search_index = f"{raw_search_index},{ingest_index}"
            else:
                search_index = raw_search_index
            timestamp_field = (
                env.get("ELASTIC_TIMESTAMP_FIELD") or "@timestamp"
            ).strip() or "@timestamp"
            kibana_url = (env.get("KIBANA_URL") or "").strip().rstrip("/")
            verify_ssl = resolve_elastic_verify_ssl(env, host_url=elastic_url)
            job_sid = ""
            matched_results: list[dict[str, Any]] = []
            latency_sec: float | None = None
            query_latency_sec: float | None = None
            proof = None
            status = "detection_miss"
            alert_time_utc = ""
            window_start = (
                started - timedelta(seconds=60)
                if started is not None
                else datetime.now(UTC) - timedelta(minutes=2)
            )
            if correlation_available and expected_names and not kibana_url:
                notes.append(
                    "Alert verification unavailable: configure KIBANA_URL for Elastic Detection Engine alert proof."
                )

            try:
                kibana_verify_ssl = (
                    resolve_elastic_verify_ssl(env, host_url=kibana_url)
                    if kibana_url
                    else verify_ssl
                )
                with (
                    httpx.Client(verify=verify_ssl, timeout=15.0, trust_env=False) as e_client,
                    (
                        contextlib.nullcontext(e_client)
                        if kibana_verify_ssl == verify_ssl
                        else httpx.Client(verify=kibana_verify_ssl, timeout=15.0, trust_env=False)
                    ) as k_client,
                ):
                    poll_start = time.perf_counter()
                    attempt = 0
                    while attempt == 0 or (time.perf_counter() - poll_start) < max_wait:
                        attempt += 1
                        if not matched_results:
                            window_end = datetime.now(UTC) + timedelta(seconds=5)
                            matched_results, job_sid = self._run_elastic_eql_search(
                                e_client,
                                elastic_url=elastic_url,
                                api_key=elastic_api_key,
                                search_index=search_index,
                                query=query_used,
                                timestamp_field=timestamp_field,
                                start_dt=window_start,
                                end_dt=window_end,
                                limit=25,
                            )
                            if matched_results:
                                query_latency_sec = max(0.001, time.perf_counter() - t0)
                                status = "query_match"
                                notes.append(
                                    f"Candidate EQL search ({job_sid}) matched {len(matched_results)} event(s) "
                                    f"in {query_latency_sec:.3f}s; this is not proof of alert firing."
                                )

                        if (
                            correlation_available
                            and expected_names
                            and started
                            and ended
                            and kibana_url
                        ):
                            from hecate_runner.bas.alerts import find_elastic_fired_alert

                            for expected_name in expected_names:
                                try:
                                    proof = find_elastic_fired_alert(
                                        k_client,
                                        kibana_url=kibana_url,
                                        api_key=elastic_api_key,
                                        rule_id=expected_name,
                                        query=disk_query,
                                        run_id=run_id,
                                        hunt_id=hunt_id,
                                        started=started,
                                        ended=ended,
                                    )
                                except Exception as exc:
                                    message = (
                                        f"Alert verification unavailable for {expected_name}: {exc}"
                                    )
                                    if message not in notes:
                                        notes.append(message)
                                if proof:
                                    break
                            if proof:
                                status = "verified_true_positive"
                                latency_sec = proof.latency_sec
                                alert_time_utc = proof.triggered_at
                                notes.append(
                                    f"Verified fired Elastic alert {proof.name} ({proof.sid}) with this run's correlated event."
                                )
                                break

                        if matched_results and (
                            not correlation_available or not expected_names or not kibana_url
                        ):
                            break
                        if (time.perf_counter() - poll_start) >= max_wait:
                            break
                        time.sleep(self.poll_interval_sec)

                if status not in {"verified_true_positive", "query_match"}:
                    if not telemetry_arrived:
                        status = "telemetry_missing"
                        notes.append("No telemetry arrived during detonation window.")
                    else:
                        notes.append(
                            f"Elastic EQL search completed with 0 matches within {max_wait:.1f}s timeout."
                        )
                if not proof:
                    notes.append(
                        "SIEM alert firing remains unverified; no correlated Elastic Detection Engine alert was observed."
                    )
            except Exception as exc:
                status = "error"
                notes.append(f"Elastic EQL / Detection Engine API exception: {exc}")
        else:
            if telemetry_arrived and forward_telemetry:
                try:
                    forwarded = forward_events_to_splunk(telemetry_events, workspace=self.workspace)
                    correlation_available = forwarded > 0
                    notes.append(f"Forwarded {forwarded} sensor event(s) to Splunk.")
                except Exception as exc:
                    notes.append(f"SIEM telemetry forwarding error: {exc}")

            # 4. Live Splunk Search Jobs API Verification
            from hecate_agent.core.splunk_client import SplunkClient

            try:
                if not splunk_host:
                    raise ValueError("Missing SPLUNK_HOST")
                client = SplunkClient(
                    host=splunk_host,
                    token=splunk_role_token("read", env),
                    username=env.get("SPLUNK_USERNAME"),
                    password=env.get("SPLUNK_PASSWORD"),
                    verify_ssl=resolve_splunk_verify_ssl(env, host_url=splunk_host),
                )
            except Exception as client_exc:
                notes.append(f"Splunk client initialization failed: {client_exc}")
                result = SiemAlertVerificationResult(
                    hunt_id=hunt_id,
                    technique_id=technique_id,
                    ability_id=ability_id,
                    bas_provider=detonation.provider,
                    fidelity_scope=fidelity_scope,
                    siem_backend="splunk",
                    status="error",
                    rule_triggered=False,
                    telemetry_arrived=telemetry_arrived,
                    detection_latency_sec=None,
                    detonation_time_utc=det_time_utc,
                    alert_time_utc="",
                    matched_events_count=0,
                    query_used=query_text,
                    notes=notes,
                )
                self._persist_result(result)
                return result

            if not correlation_available or not expected_names:
                notes.append(
                    "Alert firing cannot be correlated: a deployed hunt rule and forwarded run marker are required."
                )
            query_used = self._normalize_spl_query(query_text)
            job_sid = ""
            matched_results = []
            latency_sec = None
            query_latency_sec = None
            proof = None
            status = "detection_miss"
            alert_time_utc = ""
            earliest_time = (
                str(int((started - timedelta(seconds=60)).timestamp()))
                if started is not None
                else "-2m"
            )

            try:
                poll_start = time.perf_counter()
                while (time.perf_counter() - poll_start) < max_wait:
                    if not matched_results:
                        job_sid = client.create_search_job(
                            query=query_used,
                            earliest_time=earliest_time,
                            latest_time="now",
                        )
                        if not any(
                            f"Dispatched Splunk search job ID: {job_sid}" in n for n in notes
                        ):
                            notes.append(f"Dispatched Splunk search job ID: {job_sid}")

                        job_poll_start = time.perf_counter()
                        while time.perf_counter() < min(
                            job_poll_start + 10.0, poll_start + max_wait
                        ):
                            job_status = client.get_search_job_status(job_sid)
                            content = job_status.get("entry", [{}])[0].get("content", {})
                            is_done = content.get("isDone", False)

                            if is_done:
                                matched_results = client.get_search_results(job_sid, count=25)
                                if len(matched_results) > 0:
                                    t_alert = time.perf_counter()
                                    query_latency_sec = max(0.001, t_alert - t0)
                                    status = "query_match"
                                    notes.append(
                                        f"Candidate search matched {len(matched_results)} log event(s) in {query_latency_sec:.3f}s; "
                                        "this is not proof of alert firing."
                                    )
                                    break
                                time.sleep(1.0)
                                break

                            time.sleep(self.poll_interval_sec)

                    if correlation_available and expected_names and started and ended:
                        from hecate_runner.bas.alerts import find_fired_alert

                        for expected_name in expected_names:
                            try:
                                proof = find_fired_alert(
                                    client,
                                    name=expected_name,
                                    query=disk_query,
                                    owner=env.get("SPLUNK_USER") or "nobody",
                                    app=env.get("SPLUNK_APP") or "search",
                                    run_id=run_id,
                                    hunt_id=hunt_id,
                                    started=started,
                                    ended=ended,
                                    excluded_sid=job_sid,
                                )
                            except Exception as exc:
                                message = (
                                    f"Alert verification unavailable for {expected_name}: {exc}"
                                )
                                if message not in notes:
                                    notes.append(message)
                            if proof:
                                break
                        if proof:
                            status = "verified_true_positive"
                            latency_sec = proof.latency_sec
                            alert_time_utc = proof.triggered_at
                            notes.append(
                                f"Verified fired alert {proof.name} ({proof.sid}) with this run's correlated event."
                            )
                            break
                    if matched_results and (not correlation_available or not expected_names):
                        break
                    time.sleep(self.poll_interval_sec)

                if status not in {"verified_true_positive", "query_match"}:
                    if not telemetry_arrived:
                        status = "telemetry_missing"
                        notes.append("No telemetry arrived during detonation window.")
                    else:
                        notes.append(
                            f"Search job completed with 0 matches within {max_wait:.1f}s timeout."
                        )
                if not proof:
                    notes.append(
                        "SIEM alert firing remains unverified; no correlated fired-alert record was observed."
                    )

            except Exception as exc:
                status = "error"
                notes.append(f"Splunk search jobs API exception: {exc}")

        if fidelity_scope != "behavioral" and status in {"verified_true_positive", "query_match"}:
            status = "smoke_check_match"
            notes.append(
                "Smoke check evidence does not validate the attack technique, even if a SIEM alert fired."
            )

        tuning_suggestion = None
        if status == "detection_miss" and telemetry_events and hunt_id:
            try:
                from hecate_runner.rule_tuner import RuleTuner

                tuner = RuleTuner(self.workspace)
                suggestion_res = tuner.auto_tune_from_miss(hunt_id, telemetry_events, apply=False)
                if suggestion_res.ok:
                    tuning_suggestion = {
                        "action_summary": suggestion_res.action_summary,
                        "diff": suggestion_res.diff,
                        "new_rule_yaml": suggestion_res.new_rule_yaml,
                    }
                    notes.append(f"Auto-tuning suggestion: {suggestion_res.action_summary}")
            except Exception as tune_exc:
                log.debug("Auto-tuning suggestion generation failed: %s", tune_exc)

        result = SiemAlertVerificationResult(
            hunt_id=hunt_id,
            technique_id=technique_id,
            ability_id=ability_id,
            bas_provider=detonation.provider,
            fidelity_scope=fidelity_scope,
            siem_backend=target_backend,
            status=status,
            rule_triggered=status in {"verified_true_positive", "query_match", "smoke_check_match"},
            siem_alert_fired=proof is not None,
            cleanup_success=detonation.cleanup_success,
            query_match_latency_sec=query_latency_sec,
            verification_scope="smoke_check"
            if fidelity_scope != "behavioral"
            else "siem_alert"
            if proof
            else "siem_query",
            alert_search_id=proof.sid if proof else "",
            alert_name=proof.name if proof else "",
            run_id=run_id,
            alert_evidence=proof.event if proof else {},
            telemetry_arrived=telemetry_arrived,
            detection_latency_sec=latency_sec,
            detonation_time_utc=det_time_utc,
            alert_time_utc=alert_time_utc,
            matched_events_count=max(len(matched_results), 1 if proof else 0),
            query_used=query_used,
            search_job_id=job_sid,
            sample_events=matched_results[:3],
            notes=notes,
            tuning_suggestion=tuning_suggestion,
        )
        self._persist_result(result)
        return result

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
        """Poll SIEM for a hit of the synthesized rule in the synthetic lab index.

        Prefer explicit ``query`` / ``spl_query`` and ``rule_name`` from the rule
        just synthesized so an explicit YAML path is not re-ranked to a different
        primary. Caps search creation instead of spawning a job every second.

        This is lab evidence for ``bas-synthesize --forward-siem`` — not production
        alert-firing proof. Returns a small status dict for CLI panels.
        """
        env = splunk_settings(self.workspace)
        target_backend = self._normalize_siem_target(siem_target)
        explicit_query = query if query is not None else spl_query
        if explicit_query is not None:
            disk_query = explicit_query.strip()
            query_source = rule_name or "(explicit)"
        else:
            disk_query, query_source, _yaml = self.resolve_candidate_rule(
                hunt_id, technique_id, siem_target=target_backend
            )

        if target_backend == "elastic":
            lab_index = index or synthetic_elastic_index(self.workspace)
            if not disk_query:
                return {
                    "ok": False,
                    "status": "no_companion_eql",
                    "rule": query_source or "",
                    "index": lab_index,
                    "matched": 0,
                    "query": "",
                    "notes": [
                        f"Primary rule {query_source or '(none)'} has no companion .eql to search."
                    ],
                }
            elastic_url = (env.get("ELASTIC_URL") or "").strip()
            elastic_api_key = (env.get("ELASTIC_API_KEY") or "").strip()
            if not (elastic_url and elastic_api_key):
                return {
                    "ok": False,
                    "status": "unconfigured_credentials",
                    "rule": query_source,
                    "index": lab_index,
                    "matched": 0,
                    "query": disk_query,
                    "notes": ["ELASTIC_URL / ELASTIC_API_KEY missing; skipped SIEM lab proof."],
                }
            max_wait = max_wait_sec if max_wait_sec is not None else min(self.max_wait_sec, 15.0)
            attempts = max(1, min(max_attempts, 5))
            ts_field = (env.get("ELASTIC_TIMESTAMP_FIELD") or "@timestamp").strip() or "@timestamp"
            verify_ssl = resolve_elastic_verify_ssl(env, host_url=elastic_url)
            notes = [
                f"Lab EQL search against index={lab_index} using {query_source} "
                f"(settle={settle_sec:.1f}s, max_attempts={attempts})"
            ]
            try:
                if settle_sec > 0:
                    time.sleep(settle_sec)
                deadline = time.perf_counter() + max_wait
                matched: list[dict[str, Any]] = []
                search_id = ""
                with httpx.Client(verify=verify_ssl, timeout=15.0, trust_env=False) as client:
                    for attempt in range(1, attempts + 1):
                        if time.perf_counter() >= deadline:
                            break
                        end_dt = datetime.now(UTC) + timedelta(seconds=5)
                        start_dt = end_dt - timedelta(minutes=5)
                        matched, search_id = self._run_elastic_eql_search(
                            client,
                            elastic_url=elastic_url,
                            api_key=elastic_api_key,
                            search_index=lab_index,
                            query=disk_query,
                            timestamp_field=ts_field,
                            start_dt=start_dt,
                            end_dt=end_dt,
                            limit=10,
                        )
                        if matched:
                            notes.append(f"Matched on attempt {attempt}/{attempts}.")
                            break
                        if attempt < attempts and time.perf_counter() < deadline:
                            time.sleep(min(2.0, max(0.0, deadline - time.perf_counter())))
                ok = len(matched) > 0
                notes.append(
                    f"Elastic EQL search {search_id or '(none)'} matched {len(matched)} event(s) "
                    f"after {attempts} attempt(s)."
                )
                return {
                    "ok": ok,
                    "status": "lab_query_match" if ok else "lab_detection_miss",
                    "rule": query_source,
                    "index": lab_index,
                    "matched": len(matched),
                    "query": disk_query,
                    "search_job_id": search_id,
                    "notes": notes,
                }
            except Exception as exc:
                notes.append(f"Lab Elastic proof error: {exc}")
                return {
                    "ok": False,
                    "status": "error",
                    "rule": query_source,
                    "index": lab_index,
                    "matched": 0,
                    "query": disk_query,
                    "notes": notes,
                }

        from hecate_agent.core.splunk_client import SplunkClient

        lab_index = index or synthetic_splunk_index(self.workspace)
        if not disk_query:
            return {
                "ok": False,
                "status": "no_companion_spl",
                "rule": query_source or "",
                "index": lab_index,
                "matched": 0,
                "query": "",
                "notes": [
                    f"Primary rule {query_source or '(none)'} has no companion .spl to search."
                ],
            }

        splunk_host = env.get("SPLUNK_HOST") or env.get("SPLUNK_URL")
        splunk_token = splunk_role_token("read", env) or env.get("SPLUNK_PASSWORD")
        if not (splunk_host and splunk_token):
            return {
                "ok": False,
                "status": "unconfigured_credentials",
                "rule": query_source,
                "index": lab_index,
                "matched": 0,
                "query": disk_query,
                "notes": ["SPLUNK_HOST / read credentials missing; skipped SIEM lab proof."],
            }

        normalized = self._force_lab_index(disk_query, lab_index)
        max_wait = max_wait_sec if max_wait_sec is not None else min(self.max_wait_sec, 15.0)
        attempts = max(1, min(max_attempts, 5))
        notes = [
            f"Lab search against index={lab_index} using {query_source} "
            f"(settle={settle_sec:.1f}s, max_attempts={attempts})"
        ]
        try:
            if not splunk_host:
                raise ValueError("Missing SPLUNK_HOST")
            s_client = SplunkClient(
                host=splunk_host,
                token=splunk_role_token("read", env),
                username=env.get("SPLUNK_USERNAME"),
                password=env.get("SPLUNK_PASSWORD"),
                verify_ssl=resolve_splunk_verify_ssl(env, host_url=splunk_host),
            )
            if settle_sec > 0:
                time.sleep(settle_sec)
            deadline = time.perf_counter() + max_wait
            matched = []
            job_sid = ""
            for attempt in range(1, attempts + 1):
                if time.perf_counter() >= deadline:
                    break
                job_sid = s_client.create_search_job(
                    query=normalized, earliest_time="-5m", latest_time="now"
                )
                job_deadline = min(time.perf_counter() + 8.0, deadline)
                while time.perf_counter() < job_deadline:
                    status = s_client.get_search_job_status(job_sid)
                    content = status.get("entry", [{}])[0].get("content", {})
                    if content.get("isDone"):
                        matched = s_client.get_search_results(job_sid, count=10)
                        break
                    time.sleep(self.poll_interval_sec)
                if matched:
                    notes.append(f"Matched on attempt {attempt}/{attempts}.")
                    break
                # Indexing lag: brief backoff before the next job, not a new job/sec.
                if attempt < attempts and time.perf_counter() < deadline:
                    time.sleep(min(2.0, max(0.0, deadline - time.perf_counter())))
            ok = len(matched) > 0
            notes.append(
                f"Search job {job_sid or '(none)'} matched {len(matched)} event(s) "
                f"after {attempts} attempt(s)."
                if job_sid
                else "No search job completed."
            )
            return {
                "ok": ok,
                "status": "lab_query_match" if ok else "lab_detection_miss",
                "rule": query_source,
                "index": lab_index,
                "matched": len(matched),
                "query": normalized,
                "search_job_id": job_sid,
                "notes": notes,
            }
        except Exception as exc:
            notes.append(f"Lab SIEM proof error: {exc}")
            return {
                "ok": False,
                "status": "error",
                "rule": query_source,
                "index": lab_index,
                "matched": 0,
                "query": normalized,
                "notes": notes,
            }

    def _force_lab_index(self, raw_query: str, lab_index: str) -> str:
        """Ensure lab proof searches the synthetic index, even if SPL pins another.

        Idempotent for already-normalized lab queries, and preserves pipeline
        forms (``index=X | tstats ...``) instead of stuffing them under
        ``| spath | search``. Leading ``index=`` / ``INDEX=`` is matched
        case-insensitively. Inner refs (``where index=main``, etc.) are pinned
        to the lab index as well.
        """
        import re

        clean = raw_query.strip()
        if clean.lower().startswith("search "):
            clean = clean[7:].strip()
        clean = clean.replace("*\\\\", "*").replace("*\\", "*")
        idx = (lab_index or "").strip() or synthetic_splunk_index(self.workspace)

        if clean.lower().startswith("index="):
            _, _, rest = clean.partition(" ")
            rest = rest.strip()
            if rest.startswith("|"):
                built = f"index={idx} {rest}"
            elif rest:
                built = f"index={idx} | spath | search {rest}"
            else:
                built = f"index={idx}"
        elif clean.startswith("|"):
            built = f"index={idx} {clean}"
        elif not clean:
            built = f"index={idx}"
        else:
            built = f"index={idx} | spath | search {clean}"

        # Pin remaining index= tokens (tstats where index=…, mid-query INDEX=…).
        return re.sub(
            r'(?i)\bindex\s*=\s*(?:"[^"]*"|\'[^\']*\'|[^\s|)]+)',
            f"index={idx}",
            built,
        )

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
