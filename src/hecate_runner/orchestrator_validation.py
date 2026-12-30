"""Purple-team replay and BAS validation procedures for Orchestrator."""

from __future__ import annotations

import json
import logging
import re
import uuid
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import yaml
from hecate_agent.core.data_rules import client_system

from hecate_runner.cti.base import CTIItem
from hecate_runner.private_data import prepare_directory
from hecate_runner.workspace_paths import (
    read_artifact,
    workspace_path,
    write_artifact,
    write_unique_artifact,
)

log = logging.getLogger("hecate_runner.orchestrator")


def _persist_replay_attempt(
    workspace: Path,
    hunt_dir_name: str,
    rule_path: Path,
    hunt_id: str,
    outcome: Any,
) -> None:
    """Persist repair/tuning and failure records privately without overwriting prior history."""
    base_dir = workspace_path(workspace, ".hecate")
    attempts_dir = workspace_path(workspace, ".hecate", "replay_attempts")
    hunt_dir = workspace_path(workspace, ".hecate", "replay_attempts", hunt_dir_name)
    for directory in (base_dir, attempts_dir, hunt_dir):
        prepare_directory(directory)
    latest_path = workspace_path(
        workspace, ".hecate", "replay_attempts", hunt_dir_name, f"{rule_path.stem}.json"
    )
    stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%S%fZ")
    history_name = f"{rule_path.stem}.{stamp}-{uuid.uuid4().hex[:8]}.json"
    history_path = workspace_path(
        workspace, ".hecate", "replay_attempts", hunt_dir_name, history_name
    )
    prior_runs: list[dict[str, Any]] = []
    if latest_path.exists():
        try:
            existing = json.loads(read_artifact(latest_path, workspace=workspace))
            if isinstance(existing, dict):
                prev = existing.get("prior_runs")
                if isinstance(prev, list):
                    prior_runs = [item for item in prev if isinstance(item, dict)]
                prior_runs.append(
                    {
                        "recorded_at": existing.get("recorded_at"),
                        "history_file": existing.get("history_file"),
                        "status": existing.get("status"),
                        "tuning_rejected": existing.get("tuning_rejected"),
                        "attempts": existing.get("attempts", []),
                    }
                )
        except (OSError, ValueError, json.JSONDecodeError) as exc:
            log.warning("Could not read prior replay attempt %s: %s", latest_path.name, exc)
    record: dict[str, Any] = {
        "recorded_at": stamp,
        "history_file": history_name,
        "hunt_id": hunt_id,
        "rule": rule_path.name,
        "status": outcome.status,
        "tuning_rejected": outcome.tuning_rejected,
        "holdout": outcome.holdout,
        "attempts": list(outcome.attempts),
        "notes": list(outcome.notes),
    }
    if prior_runs:
        record["prior_runs"] = prior_runs
    serialized = json.dumps(record, indent=2, sort_keys=True) + "\n"
    write_unique_artifact(history_path, serialized, workspace=workspace, mode=0o600)
    write_artifact(latest_path, serialized, workspace=workspace, mode=0o600)


def run_purple_team_validation(
    orch: Any,
    req: Any,
    rules: list[dict[str, Any]],
    out_dir: Path,
    item: CTIItem,
) -> None:
    """Replay drafted rules against events synthesised from the source's artifacts."""
    if not rules:
        return

    try:
        from hecate_agent.core.sigma_self_tuner import SigmaSelfTuner
    except ImportError as exc:
        log.warning("Purple-team replay unavailable: %s", exc)
        return

    from hecate_runner.purple_team import (
        get_benign_sample_for_rule,
        is_scoped_threat_rule,
        replay_events,
        replay_rule,
        source_process_pair_controls,
    )

    started = orch.trail.elapsed
    tuner = SigmaSelfTuner(max_iterations=3)
    artifacts = orch._source_evidence.artifacts if orch._source_evidence is not None else []
    cti_text = orch._primary_evidence_text(item)

    techniques: list[str] = []
    for e in orch._technique_evidence or []:
        if e.get("status") in ("capability", "negated", "context"):
            continue  # recorded as dropped from the hunt, so not emulated for it
        tid = str(e.get("technique_id") or "").strip().upper()
        if tid and tid not in techniques:
            techniques.append(tid)

    meta_techs = item.metadata.get("techniques") or item.metadata.get("mitre_attack") or []
    if isinstance(meta_techs, list):
        for t in meta_techs:
            clean = str(t).strip().upper()
            if clean and clean not in techniques:
                techniques.append(clean)

    for rule in rules:
        r_techs = rule.get("techniques") or []
        if isinstance(r_techs, str):
            r_techs = [r_techs]
        for rt in r_techs:
            clean = str(rt).strip().upper()
            if clean and clean not in techniques:
                techniques.append(clean)
        ryaml = str(rule.get("rule_yaml", ""))
        for tag_m in re.findall(r"attack\.(t\d{4}(?:\.\d{3})?)", ryaml, re.IGNORECASE):
            upper_m = tag_m.upper()
            if upper_m not in techniques:
                techniques.append(upper_m)

    enable_atomic = getattr(orch.settings, "purple_team_atomic_emulation", True)
    platforms = getattr(req, "platforms", None)
    events = replay_events(
        orch._indicator_records,
        artifacts,
        cti_text=cti_text,
        techniques=techniques,
        enable_atomic=enable_atomic,
        platforms=platforms,
        http_requests=item.metadata.get("http_requests"),
    )

    req.purple_team_atomic_techniques = techniques if enable_atomic else []
    atomic_test_details: list[dict[str, str]] = []
    if enable_atomic and techniques:
        tid = ""
        try:
            from hecate_agent.api import get_atomic_tests

            for tid in techniques:
                for t in get_atomic_tests(tid, platforms=platforms):
                    atomic_test_details.append(
                        {
                            "technique_id": tid,
                            "test_id": t.get("test_id", ""),
                            "name": t.get("name", ""),
                            "command": t.get("command", ""),
                        }
                    )
        except Exception as exc:
            log.debug("Failed querying atomic tests map for technique %s: %s", tid, exc)
    req.purple_team_atomic_tests = atomic_test_details

    source_only_events: dict[str, list[dict[str, Any]]] | None = None
    _pair_positives, pair_near_misses = source_process_pair_controls(cti_text)
    review = getattr(orch, "_behavior_review", None)
    composed_by_id: dict[str, dict[str, Any]] = {}
    if isinstance(review, dict):
        for cand in review.get("candidates") or []:
            sigma_doc = cand.get("sigma")
            if isinstance(sigma_doc, dict) and sigma_doc.get("id"):
                composed_by_id[str(sigma_doc["id"])] = cand

    replayed = matched = tuned = baseline_matches = eval_errors = holdout_failed_status = 0
    holdout_passed = holdout_failed = holdout_unavailable = 0
    composed_event_total = composed_replayed = 0
    used_atomic = False
    raw_workspace = getattr(getattr(orch, "settings", None), "hecate_workspace", None)
    ws_path = Path(raw_workspace) if raw_workspace else None
    from hecate_runner.native_queries import remove_rule_artifacts, transpile_and_write_native

    for rule in rules:
        rule_yaml = str(rule.get("rule_yaml", "")).strip()
        if not rule_yaml:
            continue
        category = str(rule.get("logsource_category", ""))
        try:
            rule_doc = yaml.safe_load(rule_yaml)
        except Exception:
            rule_doc = None
        composed_cand = (
            composed_by_id.get(str(rule_doc.get("id") or ""))
            if isinstance(rule_doc, dict)
            else None
        )
        if composed_cand is not None:
            from hecate_runner.enterprise_controls import composed_controls

            controls = composed_controls(composed_cand)
            selected = {
                int(idx[0]) for idx in controls["expected"][composed_cand["id"]]["selected"]
            }
            pos_events: list[dict[str, Any]] = []
            neg_events: list[dict[str, Any]] = []
            for idx, row in enumerate(controls["rows"]):
                if any(row.get(k) not in vals for k, vals in controls["scope"].items()):
                    continue
                if idx in selected:
                    pos_events.append(row)
                else:
                    neg_events.append(row)
            composed_event_total += len(pos_events) + len(neg_events)
            composed_replayed += 1
            outcome = replay_rule(rule_yaml, pos_events, neg_events, tuner=None)
            outcome.evaluation_scope = "composed_synthetic_controls"
            outcome.notes.append(
                "Checked against predicate-derived composed synthetic controls (in-process Sigma only; run generate-pack --lab for isolated Elastic and sequence verification)."
            )
            scoped = False
        else:
            scoped = isinstance(rule_doc, dict) and is_scoped_threat_rule(rule_doc)
            if scoped and enable_atomic:
                if source_only_events is None:
                    source_only_events = replay_events(
                        orch._indicator_records,
                        artifacts,
                        cti_text=cti_text,
                        techniques=techniques,
                        enable_atomic=False,
                        platforms=platforms,
                        http_requests=item.metadata.get("http_requests"),
                    )
                rule_events = source_only_events.get(category, [])
                rule_techniques: list[str] | None = None
                rule_atomic_tests: list[str] | None = None
            else:
                rule_events = events.get(category, [])
                rule_techniques = techniques if enable_atomic else None
                if rule_techniques:
                    used_atomic = True
                rule_atomic_tests = (
                    [t["test_id"] for t in atomic_test_details] if enable_atomic else None
                )
            baseline = list(get_benign_sample_for_rule(rule_yaml))
            if category == "process_creation" and pair_near_misses:
                for nm in pair_near_misses:
                    if nm not in rule_events and nm not in baseline:
                        baseline.append(nm)
            outcome = replay_rule(
                rule_yaml,
                rule_events,
                baseline,
                tuner,
                emulated_techniques=rule_techniques,
                atomic_tests=rule_atomic_tests,
            )
            if scoped and enable_atomic:
                outcome.notes.append(
                    "Scoped rule evaluated against source-derived events only; generic Atomic Red Team tests skipped."
                )
        rule["purple_team"] = outcome.to_dict()
        path = Path(str(rule.get("path") or ""))
        should_record = bool(
            outcome.attempts
            or outcome.tuning_rejected
            or outcome.status in {"holdout_failed", "error"}
            or outcome.holdout.get("status") in {"failed", "error"}
        )
        if should_record and path.name:
            # Persist repair/tuning history under private workspace state, never
            # inside queries/<hunt_id>/.
            if ws_path is None:
                log.warning(
                    "Skipping replay attempt persistence for %s: hecate_workspace is unset",
                    path.name,
                )
            else:
                try:
                    _persist_replay_attempt(
                        ws_path,
                        out_dir.name,
                        path,
                        str(getattr(req, "hunt_id", "")),
                        outcome,
                    )
                except (OSError, ValueError) as exc:
                    log.warning("Could not persist replay attempt for %s: %s", path.name, exc)
        if outcome.holdout.get("status") == "passed":
            holdout_passed += 1
        elif outcome.holdout.get("status") in {"failed", "error"}:
            holdout_failed += 1
        else:
            holdout_unavailable += 1
        if outcome.status == "no_replay_events":
            continue
        replayed += 1
        if outcome.status == "error":
            eval_errors += 1
            if path.name:
                remove_rule_artifacts(path, workspace=ws_path)
            continue
        if path.is_file():
            text = (
                re.sub(
                    r"^x_hecate_(?:replay_matched|tuned|synthetic_holdout_status):[^\n]*\n?",
                    "",
                    outcome.final_rule,
                    flags=re.MULTILINE,
                ).rstrip()
                + "\n"
            )
            if outcome.matched:
                # Synthesised from the report, so it shows the rule can match what the
                # report describes; only BAS or real telemetry may mark a rule validated.
                text += "x_hecate_replay_matched: true\n"
            if outcome.tuned:
                text += "x_hecate_tuned: true\n"
            text += (
                "x_hecate_synthetic_holdout_status: "
                + str(outcome.holdout.get("status", "unavailable"))
                + "\n"
            )
            try:
                # Recheck and refresh the exact revision before validation consumes it.
                # Never continue with a stale sibling after a failed conversion.
                transpile_and_write_native(path, text, workspace=ws_path)
            except (OSError, ValueError, RuntimeError) as exc:
                log.error("Cannot refresh native queries for %s: %s", path.name, exc)
                remove_rule_artifacts(path, workspace=ws_path)
                outcome.status = "error"
                outcome.tuned = False
                outcome.notes.append(f"native query refresh failed: {exc}")
                rule["purple_team"] = outcome.to_dict()
                req.generation_issue = "native query refresh failed"
                eval_errors += 1
                continue
            rule["rule_yaml"] = text
        if outcome.tuned:
            tuned += 1
            rule["rule_yaml"] = rule.get("rule_yaml") or outcome.final_rule
        matched += outcome.matched
        baseline_matches += outcome.status == "baseline_match"
        holdout_failed_status += outcome.status == "holdout_failed"

    req.purple_team_rules_evaluated = replayed
    req.purple_team_rules_replay_matched = matched
    req.purple_team_rules_tuned = tuned
    req.purple_team_telemetry_count = sum(len(v) for v in events.values()) + composed_event_total
    req.purple_team_atomic_techniques = techniques if used_atomic else []
    req.purple_team_atomic_tests = atomic_test_details if used_atomic else []

    if replayed and composed_replayed == replayed:
        emulation_desc = " composed synthetic control"
        summary_source = "composed synthetic controls (in-process Sigma only)"
    elif used_atomic and composed_replayed:
        emulation_desc = f" synthesised (source artifacts, composed controls, and {len(techniques)} Atomic Red Team technique definition(s))"
        summary_source = "events synthesised from the report, composed controls, and Atomic Red Team test definitions"
    elif used_atomic:
        emulation_desc = f" synthesised (source artifacts and {len(techniques)} Atomic Red Team technique definition(s))"
        summary_source = "events synthesised from the report and Atomic Red Team test definitions"
    elif composed_replayed:
        emulation_desc = " synthesised source-artifact and composed control"
        summary_source = "events synthesised from the report and composed synthetic controls"
    else:
        emulation_desc = " synthesised source-artifact"
        summary_source = "events synthesised from the report"
    extra_status = ""
    if holdout_failed_status:
        extra_status += f", {holdout_failed_status} failed holdout"
    if eval_errors:
        extra_status += f", {eval_errors} errored"
    orch.trail.step(
        "purple_team",
        f"replayed %d of %d rule(s) against %d{emulation_desc} event(s) in %.0fs: "
        "%d matched, %d matched the benign sample, %d tuned, %d with nothing to replay%s",
        replayed,
        len(rules),
        req.purple_team_telemetry_count,
        orch.trail.elapsed - started,
        matched,
        baseline_matches,
        tuned,
        len(rules) - replayed,
        extra_status,
    )

    orch.trail.step(
        "purple_team",
        "withheld synthetic scoring: %d passed, %d failed, %d unavailable",
        holdout_passed,
        holdout_failed,
        holdout_unavailable,
    )

    if getattr(orch.settings, "draft_telemetry", None):
        return

    try:
        from hecate_runner.notifications import notify_purple_team

        tech_list = getattr(req, "attack_techniques", []) or []
        tech_label = (
            ", ".join(techniques[:3])
            if techniques
            else (str(tech_list[0]) if tech_list else "Adversary TTPs")
        )
        summary_msg = (
            f"{matched} of {replayed} replayed rules matched "
            f"({baseline_matches} baseline matches, {tuned} tuned{extra_status}) "
            f"{req.purple_team_telemetry_count} {summary_source}. "
            f"Withheld synthetic samples: {holdout_passed} passed, {holdout_failed} failed, "
            f"{holdout_unavailable} unavailable. Nothing was executed, so no rule is validated by this replay."
        )
        notify_purple_team(
            orch.settings,
            hunt_id=req.hunt_id,
            technique=tech_label,
            success=matched > 0,
            telemetry_count=req.purple_team_telemetry_count,
            summary=summary_msg,
        )
    except Exception as exc:
        log.warning("Purple-team Slack notification failed (%s)", exc)


def run_bas_validation(
    orch: Any,
    req: Any,
    rules: list[dict[str, Any]],
    out_dir: Path,
    item: CTIItem,
) -> None:
    """Execute closed-loop live adversary emulation & breach simulation (BAS) validation."""
    from hecate_runner.bas import (
        DetonationRequest,
        DetonationTarget,
        get_bas_provider,
        normalize_platform,
    )
    from hecate_runner.bas.verifier import DetectionVerifier

    started = orch.trail.elapsed
    provider_name = getattr(orch.settings, "bas_mode", "mock")
    mock_fallback_reason = ""
    if provider_name != "mock":
        from hecate_runner.bas.approved import select_approved_rule
        from hecate_runner.bas.runtime import run_approved_validation, skipped_bas

        reason = ""
        selection = None
        if not orch.settings.bas_auto_execute_live:
            reason = "Unattended live BAS is disabled; manual validation remains available."
        elif provider_name != "caldera":
            reason = "Unattended BAS is supported only for reviewed Linux CALDERA procedures."
        elif not {p.strip().lower() for p in req.platforms} & {"linux"}:
            reason = "No approved lab platform for this hunt (Linux lab only)."
        else:
            from hecate_runner.bas.approved import explain_approved_selection

            selection = select_approved_rule(
                rules, req.hypothesis.techniques, orch.settings.bas_auto_techniques
            )
            if selection is None:
                reason = explain_approved_selection(
                    rules, req.hypothesis.techniques, orch.settings.bas_auto_techniques
                )
        if reason:
            # Soft fallback whenever mock synthesis is enabled and there are rules
            # to probe — independent of auto-execute. Live lab health fallback is
            # handled separately inside CalderaConnector.
            can_mock = (
                bool(getattr(orch.settings, "bas_fallback_to_mock", False))
                and bool(getattr(orch.settings, "allow_mock_backends", False))
                and bool(rules)
            )
            if can_mock:
                log.info(
                    "Live BAS unavailable (%s); falling back to AST telemetry synthesis mock verification.",
                    reason,
                )
                orch.trail.step(
                    "bas",
                    "fallback to mock for %s: %s",
                    req.hunt_id,
                    reason,
                )
                provider_name = "mock"
                # Carried into the mock verification record below.
                mock_fallback_reason = reason
            else:
                req.bas_verification = skipped_bas(orch.settings, req.hunt_id, reason)
                result = req.bas_verification
                orch.trail.step(
                    "bas",
                    "%s for %s: %s; telemetry=%s, rule match=%s",
                    result["status"],
                    req.hunt_id,
                    result.get("reason") or "local sensor Sigma verification",
                    result.get("telemetry_arrived", False),
                    result.get("rule_triggered", False),
                )
                return
        if selection is not None and provider_name != "mock":
            procedure, rule_yaml = selection
            with client_system():  # the configured lab, and what its sensor returned
                req.bas_verification = run_approved_validation(
                    orch.settings, req.hunt_id, procedure, rule_yaml
                )
            result = req.bas_verification
            if (
                procedure.fidelity_scope != "behavioral"
                or result.get("fidelity_scope", "behavioral") != "behavioral"
            ):
                if procedure.fidelity_scope != "behavioral":
                    result["fidelity_scope"] = procedure.fidelity_scope
                result["verification_scope"] = "smoke_check"
                req.bas_rules_evaluated = result.get("evaluated_rules_count", 1)
                req.bas_rules_validated = 0
                req.bas_matched_events = 0
                result["validated_rules_count"] = 0
                result["verified_rules"] = []
                if result.get("status") == "verified_true_positive":
                    result["status"] = "smoke_check_match"
            if (
                procedure.fidelity_scope == "behavioral"
                and result.get("fidelity_scope", "behavioral") == "behavioral"
                and result.get("rule_triggered")
                and result.get("status") == "verified_true_positive"
            ):
                sensor_events = result.get("events") or []
                validated_count = 1
                verified_titles: list[str] = [result.get("rule_title") or "Selected Rule"]
                sibling_triggered_unbaselined: list[str] = []

                if sensor_events:
                    from hecate_agent.core.sigma_evaluator import SigmaEvaluator

                    for other_rule in rules:
                        other_yaml = other_rule.get("rule_yaml", "")
                        if other_yaml and other_yaml != rule_yaml:
                            try:
                                eval_res = SigmaEvaluator.evaluate_rule(
                                    other_yaml, sensor_events, []
                                )
                                if getattr(eval_res, "errors", None):
                                    log.debug(
                                        "Sigma evaluator rejected %s: %s",
                                        other_rule.get("title") or "Unnamed Rule",
                                        "; ".join(str(e) for e in eval_res.errors),
                                    )
                                elif eval_res.true_positives > 0:
                                    # No benign baseline check exists for sibling rules here.
                                    sibling_triggered_unbaselined.append(
                                        other_rule.get("title") or "Unnamed Rule"
                                    )
                            except Exception:
                                pass

                evaluated_count = len(rules) if sensor_events else 1
                # Keep BAS scorecards on bas_*; never inflate purple_team_* from live lab hits.
                req.bas_rules_evaluated = evaluated_count
                req.bas_rules_validated = validated_count
                req.bas_matched_events = result.get("matched_events_count", 1)
                result["verified_rules"] = verified_titles
                result["sibling_rules_triggered_unbaselined"] = sibling_triggered_unbaselined
                result["sibling_baseline_checked"] = False
                result["validated_rules_count"] = validated_count
                result["evaluated_rules_count"] = evaluated_count
            orch.trail.step(
                "bas",
                "%s for %s: %s; telemetry=%s, rule match=%s",
                result["status"],
                req.hunt_id,
                result.get("reason") or "local sensor Sigma verification",
                result.get("telemetry_arrived", False),
                result.get("rule_triggered", False),
            )
            return

    if not rules:
        return
    try:
        provider = get_bas_provider(provider_name, orch.settings)
    except Exception as exc:
        log.warning("BAS provider initialization failed (%s): %s", provider_name, exc)
        return

    if provider.name != "mock" and not orch.settings.bas_auto_execute_live:
        log.info("Skipping unattended live BAS; manual bas-detonate remains available.")
        return

    technique = ""
    if req.hypothesis.techniques:
        technique = req.hypothesis.techniques[0]
    elif rules:
        rule_techs = rules[0].get("techniques") or []
        if rule_techs:
            technique = rule_techs[0]

    if not technique:
        log.debug("No ATT&CK technique identified for BAS validation on %s", req.hunt_id)
        return

    try:
        scoped_platforms = {normalize_platform(p) for p in req.platforms if p.strip()}
        if len(scoped_platforms) != 1:
            raise ValueError("BAS requires one explicit supported target platform")
    except ValueError as exc:
        from hecate_runner.bas.runtime import skipped_bas

        reason = f"BAS target scope is unresolved: {exc}. Select a reviewed target manually."
        req.bas_verification = skipped_bas(orch.settings, req.hunt_id, reason)
        orch.trail.step("bas", "%s", reason)
        return
    norm_platform = next(iter(scoped_platforms))
    is_cloud = norm_platform in ("aws", "gcp", "azure", "k8s")

    allowed_hosts = list(getattr(orch.settings, "bas_allowed_hosts", []) or [])
    allowed_accounts = list(getattr(orch.settings, "bas_allowed_accounts", []) or [])

    def _preferred_host(*candidates: str) -> str:
        for candidate in candidates:
            host = str(candidate or "").strip()
            if host and (not allowed_hosts or host in allowed_hosts):
                return host
        return allowed_hosts[0] if allowed_hosts else "lab-agent-01"

    if norm_platform == "windows":
        target_host = _preferred_host(
            getattr(orch.settings, "bas_windows_host", ""),
            next((h for h in allowed_hosts if "win" in h.lower()), ""),
        )
    elif norm_platform == "linux":
        target_host = _preferred_host(
            getattr(orch.settings, "bas_linux_host", ""),
            next((h for h in allowed_hosts if "win" not in h.lower()), ""),
        )
    else:
        target_host = _preferred_host()

    target_account = allowed_accounts[0] if (allowed_accounts and is_cloud) else None

    target = DetonationTarget(
        environment="lab",
        platform=norm_platform,
        host=target_host if not is_cloud else None,
        cloud_account=target_account if is_cloud else None,
    )

    det_req = DetonationRequest(
        hunt_id=req.hunt_id,
        technique_id=technique,
        platform=norm_platform,
        target=target,
        timeout_sec=60,
        params={"rules": rules, "rule_yaml": rules[0].get("rule_yaml", "") if rules else ""},
    )

    rule_yaml = rules[0].get("rule_yaml", "")

    try:
        if provider.name == "mock":
            det_result = provider.detonate(det_req)
        else:
            with client_system():
                det_result = provider.detonate(det_req)
        verifier = DetectionVerifier()

        validated_count = 0
        simulated_count = 0
        total_matched = 0
        primary_ver_result = None

        for r_entry in rules:
            r_entry["bas_validated"] = False
            r_yaml = r_entry.get("rule_yaml", "")
            if not r_yaml:
                continue
            v_res = verifier.verify_detonation(
                detonation=det_result,
                rule_yaml=r_yaml,
            )
            if primary_ver_result is None:
                primary_ver_result = v_res
            r_entry["bas_validated"] = v_res.status.value == "verified_true_positive"
            if v_res.rule_triggered:
                total_matched += v_res.matched_events_count
                if r_entry["bas_validated"]:
                    validated_count += 1
                else:
                    simulated_count += 1

        ver_result = primary_ver_result or verifier.verify_detonation(
            detonation=det_result,
            rule_yaml=rule_yaml,
        )
        ver_dict = ver_result.to_dict()
        ver_dict["duration_seconds"] = det_result.duration_seconds
        ver_dict["validated_rules_count"] = validated_count
        ver_dict["simulation_rules_matched"] = simulated_count
        req.bas_rules_evaluated = len(rules)
        req.bas_rules_validated = validated_count
        req.bas_matched_events = total_matched if validated_count else 0
        is_simulation = (
            provider_name == "mock"
            or det_result.provider == "mock"
            or bool((det_result.raw_details or {}).get("mock_fallback"))
            or bool((det_result.raw_details or {}).get("mock_execution"))
        )
        if is_simulation:
            for r_entry in rules:
                r_entry["bas_validated"] = False
            ver_dict["provider"] = "mock"
            ver_dict["backend"] = "mock"
            ver_dict["mock_fallback"] = bool(
                (det_result.raw_details or {}).get("mock_fallback")
            ) or bool(mock_fallback_reason)
            if mock_fallback_reason:
                ver_dict["reason"] = mock_fallback_reason
                ver_dict["skip_reason"] = mock_fallback_reason
            # Never credit synthetic probes as live true positives.
            if validated_count or simulated_count or ver_dict.get("rule_triggered"):
                ver_dict["status"] = "simulation_match"
                ver_dict["verification_scope"] = "synthetic_sigma_logic"
                ver_dict["rule_triggered"] = True
                ver_dict["matched_events_count"] = total_matched
            elif det_result.success and (det_result.telemetry_signatures or []):
                # Telemetry synthesized but did not match — still a simulation probe,
                # not a live miss/telemetry gap.
                ver_dict["status"] = "simulation_no_match"
                ver_dict["verification_scope"] = "synthetic_sigma_logic"
            req.bas_rules_validated = 0
            ver_dict["validated_rules_count"] = 0
        else:
            if simulated_count:
                ver_dict["status"] = "simulation_match"
                ver_dict["verification_scope"] = "synthetic_sigma_logic"
                ver_dict["rule_triggered"] = True
                ver_dict["matched_events_count"] = total_matched
            if validated_count > 0:
                ver_dict["status"] = "verified_true_positive"
                ver_dict["rule_triggered"] = True
                ver_dict["telemetry_arrived"] = True
                ver_dict["matched_events_count"] = total_matched
                req.bas_rules_evaluated = len(rules)
                req.bas_rules_validated = validated_count
                req.bas_matched_events = total_matched
        ver_dict["total_rules_evaluated"] = len(rules)

        req.bas_verification = ver_dict

        orch.trail.step(
            "bas",
            "validated %s against %s (%s on %s) in %.0fs: status=%s, telemetry=%s, detection=%s (%d hits)",
            technique,
            provider_name.upper(),
            target.environment,
            target.host or target.cloud_account or "local",
            orch.trail.elapsed - started,
            ver_dict["status"],
            "yes" if ver_dict.get("telemetry_arrived") else "no",
            "yes" if ver_dict.get("rule_triggered") else "no",
            int(ver_dict.get("matched_events_count") or 0),
        )
        log.info(
            "BAS validation completed for %s: status=%s, triggered=%s, hits=%d",
            req.hunt_id,
            ver_dict["status"],
            bool(ver_dict.get("rule_triggered")),
            int(ver_dict.get("matched_events_count") or 0),
        )
    except Exception as exc:
        log.warning("BAS validation failed for %s (%s)", req.hunt_id, exc)
        orch.trail.step("bas", "failed for %s: %s", technique, exc)
