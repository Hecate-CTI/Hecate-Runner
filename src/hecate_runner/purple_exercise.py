"""Portfolio-wide purple team exercise assessment and ATT&CK gap diagnosis."""

from __future__ import annotations

import json
import logging
import re
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import yaml

from hecate_runner.bas.approved import (
    APPROVED_PROCEDURES,
    SYNTHETIC_PROVIDERS,
    confirms_technique,
    explain_approved_selection,
    result_fidelity_scope,
    select_approved_rule,
)
from hecate_runner.bas.rule_selection import is_incremental_stub
from hecate_runner.continuous_replay import evaluate_hunt_replay
from hecate_runner.lifecycle import parse_hunt_frontmatter
from hecate_runner.siem_history import get_tracked_query_statuses
from hecate_runner.siem_targets import QUERY_TARGET_BY_SUFFIX
from hecate_runner.workspace_paths import (
    is_valid_hunt_id,
    list_query_hunt_ids,
    normalize_hunt_id,
    query_directory,
    read_artifact,
    workspace_path,
)

log = logging.getLogger(__name__)

_TECHNIQUE_RE = re.compile(r"\b(T\d{4}(?:\.\d{3})?)\b", re.IGNORECASE)
_RETIRED_STATUSES = frozenset({"retired", "decommissioned", "suppressed", "archived", "rejected"})
_GAP_ONLY_BUCKETS = frozenset(
    {
        "alerting_config_miss",
        "telemetry_gap",
        "rule_logic_miss",
        "untestable_scope_gap",
        "unreadable_or_error",
    }
)
_ALERT_MISCONFIG_STATUSES = frozenset(
    {"disabled", "unscheduled", "alert_missing", "alert_disabled", "draft"}
)


@dataclass(frozen=True)
class BucketSpec:
    """Presentation, scoring, and gap semantics for a diagnostic bucket."""

    key: str
    label: str
    score: int
    color: str
    severity_rank: int
    is_live_verified: bool
    is_gap: bool
    default_remediation: str


# Ordered visually from strongest validation to concrete failure modes.
BUCKET_SPECS: dict[str, BucketSpec] = {
    "verified_alert": BucketSpec(
        key="verified_alert",
        label="Verified SIEM Alert",
        score=100,
        color="#1a9850",
        severity_rank=1,
        is_live_verified=True,
        is_gap=False,
        default_remediation="Live behavioral probe triggered the Sigma rule and fired a SIEM alert.",
    ),
    "local_bas_verified": BucketSpec(
        key="local_bas_verified",
        label="Local BAS Verified (No SIEM Alert Proof)",
        score=75,
        color="#66bd63",
        severity_rank=2,
        is_live_verified=True,
        is_gap=False,
        default_remediation="Run live SIEM BAS check to confirm alert scheduling and firing end-to-end.",
    ),
    "synthetic_or_smoke_only": BucketSpec(
        key="synthetic_or_smoke_only",
        label="Synthetic / Smoke Only",
        score=45,
        color="#6baed6",
        severity_rank=3,
        is_live_verified=False,
        is_gap=False,
        default_remediation=(
            "Offline replay or smoke check passed, but behavioral live detection and telemetry remain unverified."
        ),
    ),
    "alerting_config_miss": BucketSpec(
        key="alerting_config_miss",
        label="Alerting Config Miss",
        score=35,
        color="#fdae61",
        severity_rank=4,
        is_live_verified=False,
        is_gap=True,
        default_remediation=(
            "Query or local Sigma matched, but SIEM alert did not fire; inspect schedule, cron, threshold, or alert action."
        ),
    ),
    "telemetry_gap": BucketSpec(
        key="telemetry_gap",
        label="Telemetry Gap",
        score=20,
        color="#f46d43",
        severity_rank=5,
        is_live_verified=False,
        is_gap=True,
        default_remediation=(
            "Expected telemetry never reached the sensor or SIEM; verify log shipping, auditd/EDR policy, and index mapping."
        ),
    ),
    "rule_logic_miss": BucketSpec(
        key="rule_logic_miss",
        label="Rule Logic Miss",
        score=10,
        color="#d73027",
        severity_rank=6,
        is_live_verified=False,
        is_gap=True,
        default_remediation=(
            "Telemetry arrived or negative/positive test ran without expected match; inspect field normalization and Sigma conditions."
        ),
    ),
    "untestable_scope_gap": BucketSpec(
        key="untestable_scope_gap",
        label="Untestable / Scope Gap",
        score=5,
        color="#fee08b",
        severity_rank=7,
        is_live_verified=False,
        is_gap=True,
        default_remediation=(
            "No approved behavioral procedure or assessed replay case covers this target; add a safe lab procedure or independent replay fixture."
        ),
    ),
    "unreadable_or_error": BucketSpec(
        key="unreadable_or_error",
        label="Unreadable / Evaluation Error",
        score=1,
        color="#9e9ac8",
        severity_rank=8,
        is_live_verified=False,
        is_gap=True,
        default_remediation=(
            "Run under a service account with private workspace read permissions or repair corrupt hunt/query artifacts."
        ),
    ),
}

ORDERED_BUCKET_KEYS: tuple[str, ...] = tuple(BUCKET_SPECS.keys())


def _safe_norm_techniques(values: Any) -> list[str]:
    """Normalize technique references into sorted unique uppercase MITRE IDs."""
    items = values if isinstance(values, (list, tuple, set)) else [values]
    seen: set[str] = set()
    for item in items:
        if item is None:
            continue
        for match in _TECHNIQUE_RE.findall(str(item)):
            seen.add(match.upper())
    return sorted(seen)


def _extract_sigma_techniques(rule: dict[str, Any]) -> list[str]:
    """Extract MITRE technique IDs from parsed Sigma rule tags."""
    tags = rule.get("tags") or []
    if not isinstance(tags, list):
        return []
    found: set[str] = set()
    for tag in tags:
        tag_s = str(tag).strip()
        if tag_s.lower().startswith("attack."):
            for match in _TECHNIQUE_RE.findall(tag_s):
                found.add(match.upper())
    return sorted(found)


def _discover_hunt_files(workspace: Path) -> tuple[dict[str, Path], dict[str, str]]:
    """Index H-*.md files across workspace/hunts while isolating PermissionError/OSError."""
    hunt_files: dict[str, Path] = {}
    errors: dict[str, str] = {}
    hunts_root = workspace_path(workspace, "hunts")
    try:
        exists = hunts_root.is_dir()
    except OSError as exc:
        return hunt_files, {"_WORKSPACE_HUNTS_": f"Cannot inspect hunts directory: {exc}"}
    if not exists:
        return hunt_files, errors

    stack = [hunts_root]
    while stack:
        current = stack.pop()
        try:
            entries = sorted(current.iterdir())
        except OSError as exc:
            rel = str(current)
            log.debug("Skipping unreadable hunts directory %s: %s", rel, exc)
            errors[rel] = f"Directory unreadable: {exc}"
            continue
        for entry in entries:
            try:
                if entry.is_dir():
                    stack.append(entry)
                    continue
                if entry.is_file() and entry.suffix.lower() == ".md":
                    stem = entry.stem.upper()
                    if is_valid_hunt_id(stem) and stem not in hunt_files:
                        hunt_files[stem] = entry
            except OSError as exc:
                stem = entry.stem.upper()
                if is_valid_hunt_id(stem):
                    errors[stem] = f"Hunt file unreadable: {exc}"
    return hunt_files, errors


def _parse_iso_ts(value: Any) -> datetime:
    """Parse an ISO-8601 timestamp string into a UTC-aware datetime for comparison."""
    raw = str(value or "").strip()
    if not raw:
        return datetime.min.replace(tzinfo=UTC)
    try:
        dt = datetime.fromisoformat(raw.replace("Z", "+00:00"))
        return dt if dt.tzinfo is not None else dt.replace(tzinfo=UTC)
    except ValueError:
        return datetime.min.replace(tzinfo=UTC)


def _load_latest_bas_runs(workspace: Path) -> tuple[dict[str, dict[str, Any]], list[str]]:
    """Read newest private BAS run record per hunt_id from .hecate/bas/runs/*.json."""
    runs_by_hunt: dict[str, dict[str, Any]] = {}
    warnings: list[str] = []
    runs_dir = workspace_path(workspace, ".hecate", "bas", "runs")
    try:
        if not runs_dir.is_dir():
            return runs_by_hunt, warnings
        entries = sorted(runs_dir.glob("*.json"))
    except OSError as exc:
        return runs_by_hunt, [f"Cannot inspect BAS runs directory: {exc}"]

    for path in entries:
        try:
            raw = read_artifact(path, workspace)
            data = json.loads(raw)
        except (OSError, ValueError, TypeError) as exc:
            warnings.append(f"{path.name}: {exc}")
            continue
        if not isinstance(data, dict):
            continue
        hunt_id_raw = str(data.get("hunt_id") or "").strip()
        if not is_valid_hunt_id(hunt_id_raw):
            continue
        hunt_id = normalize_hunt_id(hunt_id_raw)
        ts = _parse_iso_ts(data.get("verified_at") or data.get("executed_at"))
        existing = runs_by_hunt.get(hunt_id)
        existing_ts = (
            _parse_iso_ts(existing.get("verified_at") or existing.get("executed_at"))
            if existing
            else datetime.min.replace(tzinfo=UTC)
        )
        if existing is None or ts >= existing_ts:
            runs_by_hunt[hunt_id] = data
    return runs_by_hunt, warnings


def _load_cached_replay_results(workspace: Path) -> dict[str, dict[str, Any]]:
    """Read cached continuous replay evaluation JSONs from .hecate/replay_results."""
    results: dict[str, dict[str, Any]] = {}
    replay_dir = workspace_path(workspace, ".hecate", "replay_results")
    try:
        if not replay_dir.is_dir():
            return results
        entries = sorted(replay_dir.glob("*.json"))
    except OSError:
        return results

    for path in entries:
        stem = path.stem.upper()
        if not is_valid_hunt_id(stem):
            continue
        try:
            parsed = json.loads(read_artifact(path, workspace))
            if isinstance(parsed, dict):
                results[stem] = parsed
        except (OSError, ValueError, TypeError):
            continue
    return results


def _read_query_rules(
    workspace: Path,
    hunt_id: str,
    tracked_queries: dict[tuple[str, str, str], str],
) -> tuple[list[dict[str, Any]], list[str], dict[str, list[str]]]:
    """Read Sigma YAML rules and companion native queries for one hunt safely."""
    rules: list[dict[str, Any]] = []
    errors: list[str] = []
    companions_by_stem: dict[str, list[str]] = {}
    try:
        qdir = query_directory(workspace, hunt_id)
        if not qdir.is_dir():
            return rules, errors, companions_by_stem
        files = sorted(qdir.iterdir())
    except (OSError, ValueError) as exc:
        return rules, [f"Query directory unreadable: {exc}"], companions_by_stem

    # Collect native query companions (.spl, .eql, etc.) keyed by stem.
    for path in files:
        suffix = path.suffix.lower()
        if suffix in QUERY_TARGET_BY_SUFFIX:
            companions_by_stem.setdefault(path.stem, []).append(suffix.lstrip("."))

    for path in files:
        if path.suffix.lower() not in {".yml", ".yaml"}:
            continue
        try:
            text = read_artifact(path, workspace)
        except (OSError, ValueError) as exc:
            errors.append(f"{path.name}: {exc}")
            continue
        try:
            parsed = yaml.safe_load(text)
        except yaml.YAMLError as exc:
            errors.append(f"{path.name}: invalid YAML ({exc})")
            continue
        if not isinstance(parsed, dict) or not isinstance(parsed.get("detection"), dict):
            continue

        raw_logsource = parsed.get("logsource")
        logsource: dict[str, Any] = raw_logsource if isinstance(raw_logsource, dict) else {}
        holdout = parsed.get("x_hecate_synthetic_holdout_status")
        rule_techniques = _extract_sigma_techniques(parsed)
        companion_exts = sorted(companions_by_stem.get(path.stem, []))
        tracked_statuses: dict[str, str] = {}
        for ext in companion_exts:
            target_name = QUERY_TARGET_BY_SUFFIX.get(f".{ext}", "")
            if status := tracked_queries.get((hunt_id, target_name.lower(), f"{path.stem}.{ext}")):
                tracked_statuses[target_name] = status.lower()

        rules.append(
            {
                "rule_file": path.name,
                "rule_stem": path.stem,
                "title": str(parsed.get("title") or path.stem),
                "rule_yaml": text,
                "logsource": {
                    "product": logsource.get("product"),
                    "category": logsource.get("category"),
                    "service": logsource.get("service"),
                },
                "techniques": rule_techniques,
                "companion_formats": companion_exts,
                "tracked_siem_statuses": tracked_statuses,
                "holdout_status": str(holdout).strip().lower() if holdout else None,
                "is_incremental_stub": is_incremental_stub(path, text),
            }
        )
    return rules, errors, companions_by_stem


def _classify_signals(
    *,
    hunt_errors: list[str],
    rules_count: int,
    fm: dict[str, Any],
    bas_run: dict[str, Any] | None,
    replay: dict[str, Any] | None,
    rule_entry: dict[str, Any] | None,
    approved_selected: tuple[Any, str] | None,
    approved_skip_reason: str,
) -> tuple[str, str, str]:
    """Classify a hunt or individual rule into one canonical bucket and remediation.

    Returns:
        ``(bucket_key, evidence_tier, remediation)`` honoring strict separation
        between live verified SIEM alerts, local BAS checks, and synthetic/smoke
        results.
    """
    if hunt_errors and (rule_entry is None and rules_count == 0):
        return (
            "unreadable_or_error",
            "unreadable",
            "; ".join(hunt_errors[:2]),
        )

    bas_status = (
        str((bas_run.get("status") if bas_run else None) or fm.get("bas_status") or "")
        .strip()
        .lower()
    )
    bas_provider = (
        str(
            ((bas_run.get("provider") or bas_run.get("bas_provider")) if bas_run else None)
            or fm.get("bas_provider")
            or ""
        )
        .strip()
        .lower()
    )
    bas_backend = (
        str(
            ((bas_run.get("backend") or bas_run.get("siem_backend")) if bas_run else None)
            or fm.get("bas_backend")
            or ""
        )
        .strip()
        .lower()
    )
    bas_verification_scope = (
        str(
            (bas_run.get("verification_scope") if bas_run else None)
            or fm.get("bas_verification_scope")
            or ""
        )
        .strip()
        .lower()
    )
    fm_siem_status = str(fm.get("last_siem_verification_status") or "").strip().lower()
    siem_status = (
        str(bas_run.get("status") or "").strip().lower()
        if bas_run and bas_verification_scope == "siem_query"
        else fm_siem_status
    )

    # Check if hunt-level BAS proof is scoped to specific rule filenames.
    # Correlator stubs do not inherit hunt-level live BAS credit unless explicitly listed.
    verified_rules_raw = fm.get("bas_verified_rules")
    verified_rule_names: set[str] = (
        {str(r).strip() for r in verified_rules_raw if r}
        if isinstance(verified_rules_raw, (list, tuple, set))
        else set()
    )
    is_stub = bool(rule_entry and rule_entry.get("is_incremental_stub"))
    bas_applies_to_rule = (
        rule_entry is None
        or (not is_stub and not verified_rule_names)
        or rule_entry["rule_file"] in verified_rule_names
    )

    # Determine whether BAS evidence is strictly live & behavioral vs smoke/mock.
    raw_scope = (
        result_fidelity_scope(bas_run)
        if bas_run
        else str(fm.get("bas_fidelity_scope") or "behavioral").strip().lower()
    )
    _synthetic_statuses = {"synthetic_lab_only", "synthetic_only", "synthetic_match"}
    is_mock_or_sim = (
        bas_provider in SYNTHETIC_PROVIDERS
        or bas_status.startswith("simulation")
        or bas_status in _synthetic_statuses
    )
    is_smoke_only = raw_scope == "smoke_check" or bas_status == "smoke_check_match"
    is_skipped = bas_status in {"", "skipped"}
    is_live_behavioral = (
        bas_applies_to_rule and not is_skipped and not is_mock_or_sim and not is_smoke_only
    )
    siem_checked = (
        bas_verification_scope == "siem_query"
        or bas_backend in {"splunk", "elastic", "elasticsearch", "sentinel"}
        or bool(bas_run and bas_run.get("search_job_id"))
        or bool(fm.get("last_siem_verification_status"))
    )

    bas_verified_fm = fm.get("bas_verified") is True
    bas_siem_fired: bool | None = (
        bas_run.get("siem_alert_fired")
        if bas_run and "siem_alert_fired" in bas_run
        else fm.get("bas_siem_alert_fired")
    )
    bas_confirmed = bas_applies_to_rule and (
        bool(bas_run and confirms_technique(bas_run))
        or (
            bas_verified_fm
            and is_live_behavioral
            and bas_status in {"verified", "verified_true_positive", "query_match"}
        )
    )
    telemetry_arrived = bas_run.get("telemetry_arrived") if bas_run else None
    rule_triggered = (
        bas_run.get("rule_triggered")
        if bas_run and "rule_triggered" in bas_run
        else fm.get("bas_detection_triggered")
    )

    # Replay / holdout signals (per-rule when available, else hunt rollup).
    holdout_status = rule_entry.get("holdout_status") if rule_entry else None
    replay_status: str | None = None
    replay_passed = 0
    replay_failed = 0
    replay_error = 0
    if replay and isinstance(replay, dict):
        if rule_entry:
            for rr in replay.get("rule_results") or []:
                if (
                    isinstance(rr, dict)
                    and (rr.get("rule_file") or rr.get("rule")) == rule_entry["rule_file"]
                ):
                    replay_status = str(rr.get("status") or "").lower()
                    break
        replay_passed = int(replay.get("passed_rules") or 0)
        replay_failed = int(replay.get("failed_rules") or 0)
        replay_error = int(replay.get("error_rules") or 0)

    tracked_statuses = (
        set((rule_entry.get("tracked_siem_statuses") or {}).values()) if rule_entry else set()
    )

    # 1. Rule logic miss (replay failure, holdout failure, or detection miss)
    if (
        holdout_status in {"failed", "error"}
        or replay_status in {"failed", "error"}
        or (rule_entry is None and (replay_failed > 0 or replay_error > 0))
        or (bas_applies_to_rule and siem_status == "detection_miss")
        or (
            bas_applies_to_rule
            and not is_skipped
            and not is_smoke_only
            and (
                bas_status in {"detection_miss", "simulation_no_match", "failed", "failure"}
                or (telemetry_arrived is True and rule_triggered is False)
            )
        )
    ):
        if replay_status in {"failed", "error"}:
            detail = f"Replay status={replay_status}"
        elif rule_entry is None and replay_failed > 0:
            detail = f"Replay failed_rules={replay_failed}"
        elif rule_entry is None and replay_error > 0:
            detail = f"Replay error_rules={replay_error}"
        elif holdout_status in {"failed", "error"}:
            detail = f"holdout={holdout_status}"
        else:
            detail = f"BAS/SIEM status={siem_status or bas_status or 'detection_miss'}"
        return (
            "rule_logic_miss",
            "live_miss" if is_live_behavioral else "synthetic_miss",
            f"Detection rule missed expected matching activity ({detail}).",
        )

    # 2. Telemetry gap (probe executed, sensor/SIEM observed no events)
    if bas_applies_to_rule and (
        siem_status == "telemetry_missing"
        or (
            is_live_behavioral
            and (
                bas_status == "telemetry_missing"
                or (telemetry_arrived is False and bas_status != "error")
            )
        )
    ):
        return (
            "telemetry_gap",
            "live_telemetry_gap",
            "Technique executed against lab/SIEM without producing expected log telemetry.",
        )

    # 3. Alerting config miss (query/Sigma matched, no SIEM alert fired or alert disabled)
    if bool(tracked_statuses & _ALERT_MISCONFIG_STATUSES) or (
        bas_applies_to_rule
        and (
            siem_status == "query_match"
            or bas_status == "query_match"
            or (
                is_live_behavioral
                and siem_checked
                and bas_siem_fired is False
                and (rule_triggered is True or bas_status == "verified_true_positive")
            )
        )
    ):
        return (
            "alerting_config_miss",
            "siem_query_without_alert",
            (
                "Query/Sigma logic matched events, but SIEM alert did not fire or is disabled/unscheduled."
            ),
        )

    # 4. Unreadable partial rule error before assuming green if unreadable artifacts remain
    if hunt_errors and rule_entry is None and not bas_confirmed:
        return (
            "unreadable_or_error",
            "unreadable",
            "; ".join(hunt_errors[:2]),
        )

    # 5. Live behavioral SIEM alert verified
    if is_live_behavioral and bas_confirmed and bas_siem_fired is True:
        return (
            "verified_alert",
            "siem_alert_verified",
            BUCKET_SPECS["verified_alert"].default_remediation,
        )

    # 6. Live behavioral local BAS verified (SIEM alert firing not yet checked)
    if is_live_behavioral and bas_confirmed:
        return (
            "local_bas_verified",
            "local_bas_validated",
            BUCKET_SPECS["local_bas_verified"].default_remediation,
        )

    # 7. Synthetic replay or smoke check only (never counted as live coverage!)
    rule_replay_passed = replay_status == "passed" or (
        rule_entry is None and replay_passed > 0 and replay_failed == 0 and replay_error == 0
    )
    if (
        (bas_applies_to_rule and (is_smoke_only or is_mock_or_sim))
        or rule_replay_passed
        or holdout_status == "passed"
    ):
        mode_note = (
            "smoke_check"
            if (bas_applies_to_rule and is_smoke_only)
            else "synthetic_lab_only"
            if (bas_applies_to_rule and bas_status in _synthetic_statuses)
            else "mock_simulation"
            if (bas_applies_to_rule and is_mock_or_sim)
            else "synthetic_replay"
        )
        eligibility_note = (
            f" Approved procedure available ({approved_selected[0].technique_id})."
            if approved_selected
            else f" {approved_skip_reason}"
            if approved_skip_reason
            else ""
        )
        return (
            "synthetic_or_smoke_only",
            mode_note,
            f"Validated only via {mode_note}; live behavioral detection remains unverified.{eligibility_note}",
        )

    # 8. BAS errored with no fallback synthetic pass
    if bas_applies_to_rule and bas_status == "error":
        reason = str((bas_run.get("reason") if bas_run else "") or "BAS execution errored")
        return (
            "unreadable_or_error",
            "bas_error",
            f"BAS validation errored: {reason}",
        )

    # 9. Untestable / scope gap
    if approved_selected is not None:
        return (
            "untestable_scope_gap",
            "untested",
            (
                f"Approved BAS procedure {approved_selected[0].ability_id} ({approved_selected[0].technique_id}) "
                "is eligible but has not been executed yet; run `hecate-runner bas-verify`."
            ),
        )
    return (
        "untestable_scope_gap",
        "untested",
        approved_skip_reason or BUCKET_SPECS["untestable_scope_gap"].default_remediation,
    )


def _assess_single_hunt(
    workspace: Path,
    hunt_id: str,
    *,
    hunt_path: Path | None,
    hunt_read_error: str | None,
    bas_run: dict[str, Any] | None,
    replay_result: dict[str, Any] | None,
    tracked_queries: dict[tuple[str, str, str], str],
    allowed_techniques: list[str],
    include_retired: bool,
    run_replay: bool,
) -> dict[str, Any] | None:
    """Assess one hunt across frontmatter, rules, BAS runs, replay, and SIEM state."""
    hunt_errors: list[str] = []
    if hunt_read_error:
        hunt_errors.append(hunt_read_error)

    fm: dict[str, Any] = {}
    if hunt_path is not None and not hunt_read_error:
        try:
            content = read_artifact(hunt_path, workspace)
            fm, raw_fm, _ = parse_hunt_frontmatter(content)
            if not fm and (raw_fm.strip() or content.lstrip().startswith("---")):
                hunt_errors.append(f"{hunt_path.name}: invalid or unclosed YAML frontmatter")
        except (OSError, ValueError) as exc:
            hunt_errors.append(f"{hunt_path.name}: {exc}")

    status_raw = str(fm.get("status") or "").strip().lower()
    if not include_retired and status_raw in _RETIRED_STATUSES:
        return None

    rules, rule_errors, _ = _read_query_rules(workspace, hunt_id, tracked_queries)
    hunt_errors.extend(rule_errors)

    if run_replay and replay_result is None and rules:
        try:
            replay_result = evaluate_hunt_replay(workspace, hunt_id)
        except Exception as exc:
            hunt_errors.append(f"Replay evaluation failed: {exc}")

    hunt_techs = set(_safe_norm_techniques(fm.get("techniques")))
    for rule in rules:
        hunt_techs.update(rule["techniques"])
    if bas_run and bas_run.get("technique_id"):
        hunt_techs.update(_safe_norm_techniques(bas_run.get("technique_id")))
    techniques = sorted(hunt_techs)

    approved_selected = select_approved_rule(rules, techniques, allowed_techniques)
    approved_skip_reason = (
        explain_approved_selection(rules, techniques, allowed_techniques)
        if approved_selected is None
        else ""
    )

    rule_assessments: list[dict[str, Any]] = []
    for rule in rules:
        rule_bucket, rule_tier, rule_remediation = _classify_signals(
            hunt_errors=hunt_errors,
            rules_count=len(rules),
            fm=fm,
            bas_run=bas_run,
            replay=replay_result,
            rule_entry=rule,
            approved_selected=approved_selected,
            approved_skip_reason=approved_skip_reason,
        )
        rule_assessments.append(
            {
                "rule_file": rule["rule_file"],
                "title": rule["title"],
                "techniques": rule["techniques"],
                "logsource": rule["logsource"],
                "companion_formats": rule["companion_formats"],
                "tracked_siem_statuses": rule["tracked_siem_statuses"],
                "bucket": rule_bucket,
                "evidence_tier": rule_tier,
                "remediation": rule_remediation,
            }
        )

    hunt_bucket, evidence_tier, remediation = _classify_signals(
        hunt_errors=hunt_errors,
        rules_count=len(rules),
        fm=fm,
        bas_run=bas_run,
        replay=replay_result,
        rule_entry=None,
        approved_selected=approved_selected,
        approved_skip_reason=approved_skip_reason,
    )

    # Roll up active rule-level misses (rule_logic_miss, telemetry_gap, alerting_config_miss)
    # so hunt counts never contradict rule counts or mask confirmed rule failures.
    _active_miss_buckets = {"rule_logic_miss", "telemetry_gap", "alerting_config_miss"}
    active_rule_misses = [r for r in rule_assessments if r["bucket"] in _active_miss_buckets]
    if active_rule_misses:
        worst_miss = max(
            active_rule_misses,
            key=lambda r: BUCKET_SPECS[r["bucket"]].severity_rank,
        )
        if (
            hunt_bucket not in _active_miss_buckets
            or BUCKET_SPECS[worst_miss["bucket"]].severity_rank
            > BUCKET_SPECS[hunt_bucket].severity_rank
        ):
            hunt_bucket = worst_miss["bucket"]
            evidence_tier = worst_miss["evidence_tier"]
            remediation = f"{worst_miss['rule_file']}: {worst_miss['remediation']}"

    # Propagate unreadable error flag if rules exist alongside unreadable siblings and hunt otherwise looks only untestable.
    if hunt_errors and hunt_bucket == "untestable_scope_gap":
        hunt_bucket = "unreadable_or_error"
        evidence_tier = "unreadable"
        remediation = "; ".join(hunt_errors[:2])

    return {
        "hunt_id": hunt_id,
        "title": str(fm.get("title") or (rules[0]["title"] if rules else hunt_id)),
        "status": status_raw or "unknown",
        "platform": fm.get("platform") or fm.get("target_platform") or "unspecified",
        "techniques": techniques,
        "bucket": hunt_bucket,
        "bucket_label": BUCKET_SPECS[hunt_bucket].label,
        "evidence_tier": evidence_tier,
        "remediation": remediation,
        "bas_summary": {
            "status": (bas_run.get("status") if bas_run else fm.get("bas_status")) or "none",
            "provider": (
                (bas_run.get("provider") or bas_run.get("bas_provider"))
                if bas_run
                else fm.get("bas_provider")
            )
            or "none",
            "fidelity_scope": (
                result_fidelity_scope(bas_run)
                if bas_run
                else fm.get("bas_fidelity_scope") or "unknown"
            ),
            "siem_alert_fired": (
                bas_run.get("siem_alert_fired")
                if bas_run and "siem_alert_fired" in bas_run
                else fm.get("bas_siem_alert_fired")
            ),
            "last_siem_verification_status": fm.get("last_siem_verification_status"),
            "approved_eligible": approved_selected is not None,
            "approved_procedure_id": approved_selected[0].ability_id if approved_selected else None,
        },
        "replay_summary": {
            "evaluated": replay_result is not None,
            "passed_rules": int(replay_result.get("passed_rules") or 0) if replay_result else 0,
            "failed_rules": int(replay_result.get("failed_rules") or 0) if replay_result else 0,
            "not_assessed_rules": (
                int(replay_result.get("not_assessed_rules") or 0) if replay_result else 0
            ),
            "error_rules": int(replay_result.get("error_rules") or 0) if replay_result else 0,
        },
        "errors": hunt_errors,
        "rules": rule_assessments,
    }


def _aggregate_techniques(hunts: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Aggregate hunt classifications per MITRE ATT&CK technique."""
    by_tech: dict[str, list[dict[str, Any]]] = {}
    for hunt in hunts:
        for tid in hunt.get("techniques") or []:
            by_tech.setdefault(tid, []).append(hunt)

    rows: list[dict[str, Any]] = []
    for tid in sorted(by_tech):
        related = by_tech[tid]
        # Technique takes its strongest achieved coverage bucket, UNLESS any active
        # miss/gap exists across hunts, which surfaces the gap for remediation.
        gap_hunts = [h for h in related if h["bucket"] in _GAP_ONLY_BUCKETS]
        if gap_hunts:
            dominant = max(gap_hunts, key=lambda h: BUCKET_SPECS[h["bucket"]].severity_rank)
        else:
            dominant = min(related, key=lambda h: BUCKET_SPECS[h["bucket"]].severity_rank)
        rows.append(
            {
                "technique_id": tid,
                "bucket": dominant["bucket"],
                "bucket_label": BUCKET_SPECS[dominant["bucket"]].label,
                "hunts": [h["hunt_id"] for h in related],
                "hunt_buckets": {h["hunt_id"]: h["bucket"] for h in related},
                "remediation": dominant["remediation"],
            }
        )
    return rows


def run_purple_exercise(
    workspace: Path,
    *,
    hunt_ids: list[str] | None = None,
    include_retired: bool = False,
    run_replay: bool = False,
    allowed_techniques: list[str] | None = None,
) -> dict[str, Any]:
    """Run a portfolio-wide purple team exercise and ATT&CK gap diagnosis.

    Correlates hunt markdown frontmatter, Sigma rules, private BAS execution
    records, independent replay results, approved BAS eligibility, and SIEM
    deployment tracking without modifying files or executing live detonations.
    """
    ws = Path(workspace).resolve()
    allowed = (
        [t.upper() for t in allowed_techniques]
        if allowed_techniques is not None
        else sorted(APPROVED_PROCEDURES.keys())
    )

    hunt_files, read_errors = _discover_hunt_files(ws)
    queries_root = workspace_path(ws, "queries")
    try:
        query_hunts = list_query_hunt_ids(queries_root) if queries_root.is_dir() else []
    except OSError as exc:
        read_errors["_WORKSPACE_QUERIES_"] = f"Cannot list queries directory: {exc}"
        query_hunts = []

    all_ids = sorted(
        set(hunt_files.keys()) | set(query_hunts) | {k for k in read_errors if is_valid_hunt_id(k)}
    )
    if hunt_ids:
        requested = {normalize_hunt_id(item) for item in hunt_ids}
        all_ids = [hid for hid in all_ids if hid in requested]

    bas_runs, bas_warnings = _load_latest_bas_runs(ws)
    replay_cache = _load_cached_replay_results(ws)
    tracked_queries = get_tracked_query_statuses(ws)

    hunts: list[dict[str, Any]] = []
    for hid in all_ids:
        assessed = _assess_single_hunt(
            ws,
            hid,
            hunt_path=hunt_files.get(hid),
            hunt_read_error=read_errors.get(hid),
            bas_run=bas_runs.get(hid),
            replay_result=replay_cache.get(hid),
            tracked_queries=tracked_queries,
            allowed_techniques=allowed,
            include_retired=include_retired,
            run_replay=run_replay,
        )
        if assessed is not None:
            hunts.append(assessed)

    bucket_counts = {key: 0 for key in ORDERED_BUCKET_KEYS}
    rule_bucket_counts = {key: 0 for key in ORDERED_BUCKET_KEYS}
    total_rules = 0
    for hunt in hunts:
        bucket_counts[hunt["bucket"]] += 1
        for rule in hunt["rules"]:
            rule_bucket_counts[rule["bucket"]] += 1
            total_rules += 1

    technique_gaps = _aggregate_techniques(hunts)
    total_hunts = len(hunts)
    live_alert_count = bucket_counts["verified_alert"]
    live_bas_count = live_alert_count + bucket_counts["local_bas_verified"]
    synthetic_count = bucket_counts["synthetic_or_smoke_only"]

    tech_total = len(technique_gaps)
    tech_live = sum(
        1 for t in technique_gaps if t["bucket"] in {"verified_alert", "local_bas_verified"}
    )
    tech_with_gaps = sum(1 for t in technique_gaps if t["bucket"] in _GAP_ONLY_BUCKETS)

    def _pct(num: int, den: int) -> float:
        return round((num / den) * 100.0, 1) if den > 0 else 0.0

    permission_denied_hunts = sum(
        1
        for h in hunts
        if h["bucket"] == "unreadable_or_error"
        and any("permission denied" in err.lower() for err in h.get("errors") or [])
    )

    workspace_errors = [v for k, v in read_errors.items() if not is_valid_hunt_id(k)] + bas_warnings

    return {
        "generated_at": datetime.now(UTC).isoformat(),
        "workspace": str(ws),
        "summary": {
            "total_hunts": total_hunts,
            "total_rules": total_rules,
            "bucket_counts": bucket_counts,
            "rule_bucket_counts": rule_bucket_counts,
            "permission_denied_hunts": permission_denied_hunts,
            "coverage_metrics": {
                "live_alert_verified_pct": _pct(live_alert_count, total_hunts),
                "live_bas_verified_pct": _pct(live_bas_count, total_hunts),
                "synthetic_or_smoke_pct": _pct(synthetic_count, total_hunts),
            },
            "techniques_total": tech_total,
            "techniques_live_verified": tech_live,
            "techniques_with_gaps": tech_with_gaps,
            "has_actionable_gaps": any(bucket_counts[k] > 0 for k in _GAP_ONLY_BUCKETS),
        },
        "workspace_warnings": workspace_errors,
        "hunts": hunts,
        "technique_gaps": technique_gaps,
    }


def build_gap_navigator_layer(
    report: dict[str, Any],
    *,
    name: str = "Hecate Purple Exercise Coverage & Gaps",
    description: str | None = None,
) -> dict[str, Any]:
    """Build a MITRE ATT&CK Navigator v4.5/v5.0 layer colored by gap bucket."""
    try:
        from hecate_agent.core.attack_matrix import get_attack_version, get_technique

        attack_ver = get_attack_version()
    except Exception:
        attack_ver = "16"
        get_technique = None  # type: ignore[assignment]

    techniques_entries: list[dict[str, Any]] = []
    for tech in report.get("technique_gaps") or []:
        tid = tech["technique_id"]
        bucket_key = tech["bucket"]
        spec = BUCKET_SPECS[bucket_key]
        hunts_str = ", ".join(tech.get("hunts") or [])

        tactics: list[str] = []
        if get_technique is not None:
            info = get_technique(tid)
            raw_tactics = info.get("tactic_shortnames") if isinstance(info, dict) else None
            if raw_tactics:
                tactics = [str(t) for t in raw_tactics]

        base_entry = {
            "techniqueID": tid,
            "score": spec.score,
            "color": spec.color,
            "comment": f"{spec.label} | Hunts: {hunts_str} | {tech.get('remediation', '')}",
            "enabled": True,
            "metadata": [
                {"name": "gap_bucket", "value": bucket_key},
                {"name": "hunts", "value": hunts_str},
            ],
            "showSubtechniques": "." in tid,
        }
        if tactics:
            for tactic in tactics:
                entry = dict(base_entry)
                entry["tactic"] = tactic
                techniques_entries.append(entry)
        else:
            techniques_entries.append(base_entry)

    legend_items = [
        {"label": f"{spec.label} ({spec.score})", "color": spec.color}
        for spec in BUCKET_SPECS.values()
    ]
    summary = report.get("summary") or {}
    cov = summary.get("coverage_metrics") or {}
    default_desc = (
        f"Portfolio Purple Exercise across {summary.get('total_hunts', 0)} hunts: "
        f"{cov.get('live_alert_verified_pct', 0.0)}% live alert verified, "
        f"{cov.get('live_bas_verified_pct', 0.0)}% live BAS verified, "
        f"{summary.get('techniques_with_gaps', 0)} techniques with open gaps."
    )

    return {
        "name": name,
        "versions": {
            "attack": attack_ver,
            "navigator": "5.0.0",
            "layer": "4.5",
        },
        "domain": "enterprise-attack",
        "description": description or default_desc,
        "filters": {"platforms": ["Linux", "macOS", "Windows", "Containers"]},
        "sorting": 0,
        "layout": {
            "layout": "side",
            "aggregateFunction": "average",
            "showID": False,
            "showName": True,
            "showAggregateScores": True,
            "countUnscored": False,
        },
        "hideDisabled": False,
        "techniques": techniques_entries,
        "gradient": {
            "colors": ["#d73027", "#fee08b", "#1a9850"],
            "minValue": 0,
            "maxValue": 100,
        },
        "legendItems": legend_items,
        "showTacticRowBackground": False,
        "tacticRowBackground": "#dddddd",
        "selectTechniquesAcrossTactics": True,
        "selectSubtechniquesWithParent": False,
    }


def render_purple_exercise_markdown(report: dict[str, Any]) -> str:
    """Render an actionable Markdown summary of purple exercise findings and gaps."""
    summary = report.get("summary") or {}
    buckets = summary.get("bucket_counts") or {}
    cov = summary.get("coverage_metrics") or {}

    lines = [
        "# Hecate Portfolio Purple Team Exercise & ATT&CK Gap Report",
        "",
        f"- **Generated:** `{report.get('generated_at', '')}`",
        f"- **Workspace:** `{report.get('workspace', '')}`",
        f"- **Hunts Assessed:** {summary.get('total_hunts', 0)} ({summary.get('total_rules', 0)} Sigma rules)",
        f"- **Live SIEM Alert Verified:** {cov.get('live_alert_verified_pct', 0.0)}%",
        f"- **Live BAS Verified (incl. local sensor):** {cov.get('live_bas_verified_pct', 0.0)}%",
        f"- **Synthetic / Smoke Only (not counted as live):** {cov.get('synthetic_or_smoke_pct', 0.0)}%",
        f"- **ATT&CK Techniques Covered / Open Gaps:** {summary.get('techniques_total', 0)} total, "
        f"{summary.get('techniques_live_verified', 0)} live verified, "
        f"{summary.get('techniques_with_gaps', 0)} with gaps",
    ]
    if perm_denied := summary.get("permission_denied_hunts", 0):
        lines.append(
            f"- **Unreadable Due to Permissions:** {perm_denied} hunt(s) require private workspace service-role access"
        )
    lines.extend(
        [
            "",
            "## Diagnostic Bucket Breakdown",
            "",
            "| Bucket | Hunts | Rules | Classification |",
            "| --- | ---: | ---: | --- |",
        ]
    )

    rule_counts = summary.get("rule_bucket_counts") or {}
    for key in ORDERED_BUCKET_KEYS:
        spec = BUCKET_SPECS[key]
        kind = (
            "Live Coverage"
            if spec.is_live_verified
            else ("Non-Live Proof" if not spec.is_gap else "Gap")
        )
        lines.append(
            f"| {spec.label} | {buckets.get(key, 0)} | {rule_counts.get(key, 0)} | {kind} |"
        )

    gap_hunts = [h for h in (report.get("hunts") or []) if h["bucket"] in _GAP_ONLY_BUCKETS]
    gap_hunts.sort(key=lambda h: (BUCKET_SPECS[h["bucket"]].severity_rank, h["hunt_id"]))
    if gap_hunts:
        lines.extend(["", "## Prioritized Gap Remediation", ""])
        for hunt in gap_hunts:
            techs = ", ".join(hunt.get("techniques") or []) or "none"
            lines.append(
                f"- **{hunt['hunt_id']}** (`{hunt['bucket']}` | techniques: `{techs}`): {hunt['remediation']}"
            )

    if warnings := report.get("workspace_warnings"):
        lines.extend(["", "## Workspace Warnings", ""])
        for warning in warnings:
            lines.append(f"- {warning}")

    lines.append("")
    return "\n".join(lines)
