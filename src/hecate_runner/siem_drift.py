"""Detection-as-Code SIEM query drift auditing and automated reconciliation engine.

Provides automated periodic and on-demand synchronization sweeps across target SIEMs
and EDR platforms to detect out-of-band rule modifications, deletions, or configuration drift,
and offers one-click automated reconciliation back to git-authoritative Sigma definitions.
"""

from __future__ import annotations

import logging
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from hecate_runner.deploy_safety import live_deploy_blockers
from hecate_runner.lifecycle import get_hunt_lifecycle, set_hunt_lifecycle
from hecate_runner.siem_deployment import (
    deploy_query_snapshot,
    load_hunt_queries,
    sync_queries_for_hunt,
    sync_query_snapshot,
    undeploy_queries_for_hunt,
)
from hecate_runner.siem_history import (
    get_detection_validations,
    get_drift_db_path,
    get_drift_history,
    get_query_versions,
    get_siem_drift_metrics,
    get_tracked_query_statuses,
    init_drift_db,
    invalidate_hunt_drift_watermark,
    load_drift_state,
    record_audit_sweep,
    record_detection_validation,
    record_query_version,
    record_reconciliation_event,
    record_undeployment,
    save_drift_state,
)
from hecate_runner.siem_targets import should_filter_wildcard_targets, target_has_credentials
from hecate_runner.workspace_paths import (
    is_valid_hunt_id,
    list_query_hunt_ids,
    query_directory,
)

log = logging.getLogger(__name__)

# Preserve the public imports for users of the original combined module.
__all__ = [
    "audit_workspace_queries",
    "build_siem_markdown_report",
    "decommission_hunt_queries",
    "get_detection_validations",
    "get_drift_db_path",
    "get_drift_history",
    "get_query_versions",
    "get_siem_drift_metrics",
    "get_tracked_query_statuses",
    "init_drift_db",
    "invalidate_hunt_drift_watermark",
    "load_drift_state",
    "reconcile_all_drifted_queries",
    "reconcile_hunt_queries",
    "record_audit_sweep",
    "record_detection_validation",
    "record_query_version",
    "record_reconciliation_event",
    "save_drift_state",
]


def _hunt_query_mtime_ns(hunt_dir: Path) -> int:
    """Newest mtime among query files in a hunt directory (0 if empty/missing)."""
    newest = 0
    try:
        for path in hunt_dir.iterdir():
            if path.is_file():
                newest = max(newest, path.stat().st_mtime_ns)
    except OSError:
        return 0
    return newest


_CLEAN_AUDIT_STATUSES = frozenset({"in_sync", "dry_run", "decommissioned"})


def _hunt_results_are_clean(results: list[dict[str, Any]]) -> bool:
    """True when every prior result is sync-clean (safe to watermark-skip)."""
    if not results:
        return False
    return all(str(r.get("status") or "") in _CLEAN_AUDIT_STATUSES for r in results)


def audit_workspace_queries(
    workspace: Path,
    target: str | None = None,
    dry_run: bool = True,
    trigger: str = "cli",
    *,
    force: bool = False,
) -> dict[str, Any]:
    """Audit all hunting queries in workspace against live or simulated SIEM/EDR platforms.

    Args:
        workspace: Path to the root Hecate workspace.
        target: Optional platform filter (e.g. 'splunk_spl', 'sentinel_kql').
        dry_run: When True, simulates the sync check without making network calls.
        trigger: Operational trigger initiating the audit ('cli', 'daemon', 'slack:<user>').
        force: When True, ignore per-hunt mtime watermarks and re-sync everything.

    Returns:
        Structured audit report including aggregated counts and per-hunt breakdown.
    """
    queries_root = workspace / "queries"
    if not queries_root.exists():
        log.warning("No queries directory found at %s", queries_root)
        return {
            "total_hunts": 0,
            "total_queries": 0,
            "in_sync_count": 0,
            "decommissioned_count": 0,
            "pending_decommission_count": 0,
            "not_deployed_count": 0,
            "drifted_count": 0,
            "missing_count": 0,
            "error_count": 0,
            "skipped_unchanged": 0,
            "hunts": {},
            "drifted_by_hunt": {},
            "missing_by_hunt": {},
            "decommissioned_by_hunt": {},
            "pending_decommission_by_hunt": {},
            "not_deployed_by_hunt": {},
            "hunt_lifecycles": {},
            "hunt_watermarks": {},
            "audited_at": datetime.now(UTC).isoformat(),
            "dry_run": dry_run,
        }

    hunt_dirs = sorted(
        [queries_root / hunt_id for hunt_id in list_query_hunt_ids(queries_root)],
        key=lambda p: p.name,
    )
    total_queries = 0
    in_sync_count = 0
    decommissioned_count = 0
    pending_decommission_count = 0
    not_deployed_count = 0
    drifted_count = 0
    missing_count = 0
    error_count = 0
    skipped_unchanged = 0

    all_hunts: dict[str, list[dict[str, Any]]] = {}
    drifted_by_hunt: dict[str, list[dict[str, Any]]] = {}
    missing_by_hunt: dict[str, list[dict[str, Any]]] = {}
    decommissioned_by_hunt: dict[str, list[dict[str, Any]]] = {}
    pending_decommission_by_hunt: dict[str, list[dict[str, Any]]] = {}
    not_deployed_by_hunt: dict[str, list[dict[str, Any]]] = {}
    hunt_lifecycles: dict[str, dict[str, Any]] = {}
    hunt_watermarks: dict[str, dict[str, Any]] = {}

    tracked_statuses = get_tracked_query_statuses(workspace)
    prior_state = load_drift_state(workspace) or {}
    prior_watermarks: dict[str, Any] = dict(prior_state.get("hunt_watermarks") or {})
    prior_hunts: dict[str, Any] = dict(prior_state.get("hunts") or {})

    import threading
    from concurrent.futures import ThreadPoolExecutor, as_completed

    from hecate_agent.api import get_query_deployer

    from hecate_runner.deploy_safety import load_verified_environment_fields
    from hecate_runner.lifecycle import (
        build_hunt_path_index,
    )
    from hecate_runner.lifecycle import (
        get_hunt_lifecycle as _default_get_hunt_lifecycle,
    )
    from hecate_runner.siem_deployment import _load_workspace_dotenv

    _load_workspace_dotenv(workspace)
    hunt_path_index = build_hunt_path_index(workspace)
    cached_env_fields = load_verified_environment_fields(workspace)

    worker_local = threading.local()
    worker_deployers: list[Any] = []
    deployers_lock = threading.Lock()

    def _get_worker_deployer() -> Any:
        dep = getattr(worker_local, "deployer", None)
        if dep is None:
            dep = get_query_deployer()
            worker_local.deployer = dep
            with deployers_lock:
                worker_deployers.append(dep)
        return dep

    def _sync_one(
        h_dir: Path,
    ) -> tuple[str, dict[str, Any], list[dict[str, Any]], bool, int]:
        hunt_id = h_dir.name
        indexed_path = hunt_path_index.get(hunt_id.upper())
        if get_hunt_lifecycle is not _default_get_hunt_lifecycle:
            lifecycle = get_hunt_lifecycle(workspace, hunt_id)
        elif indexed_path is None:
            lifecycle = {
                "hunt_id": hunt_id,
                "found": False,
                "status": "planning",
                "raw_status": "planning",
                "is_active": True,
                "is_testing": False,
                "is_deprecated": False,
                "is_retired": False,
                "path": None,
            }
        else:
            lifecycle = get_hunt_lifecycle(workspace, hunt_id, hunt_path=indexed_path)
        mtime_ns = _hunt_query_mtime_ns(h_dir)
        prior_wm = prior_watermarks.get(hunt_id) or {}
        prior_results = prior_hunts.get(hunt_id) or []
        if (
            not force
            and isinstance(prior_wm, dict)
            and int(prior_wm.get("mtime_ns") or 0) == mtime_ns
            and mtime_ns > 0
            and _hunt_results_are_clean(prior_results if isinstance(prior_results, list) else [])
            and not lifecycle.get("is_retired", False)
        ):
            return hunt_id, lifecycle, list(prior_results), True, mtime_ns
        results = sync_queries_for_hunt(
            workspace,
            hunt_id,
            dry_run=dry_run,
            target=target,
            deployer=_get_worker_deployer(),
            skip_dotenv=True,
        )
        return hunt_id, lifecycle, results or [], False, mtime_ns

    # Bound parallelism: remote SIEM APIs rate-limit; keep order stable via hunt_id sort.
    max_workers = min(4, max(1, len(hunt_dirs)))
    synced: list[tuple[str, dict[str, Any], list[dict[str, Any]], bool, int]] = []
    try:
        with ThreadPoolExecutor(max_workers=max_workers) as pool:
            futures = [pool.submit(_sync_one, h_dir) for h_dir in hunt_dirs]
            for fut in as_completed(futures):
                synced.append(fut.result())
    finally:
        for dep in worker_deployers:
            try:
                if hasattr(dep, "close"):
                    dep.close()
            except Exception:
                pass
    synced.sort(key=lambda item: item[0])

    for hunt_id, lifecycle, results, reused, mtime_ns in synced:
        hunt_lifecycles[hunt_id] = lifecycle
        is_retired = lifecycle.get("is_retired", False)
        if reused:
            skipped_unchanged += 1
        if not results:
            continue

        all_hunts[hunt_id] = results
        total_queries += len(results)

        hunt_drifted: list[dict[str, Any]] = []
        hunt_missing: list[dict[str, Any]] = []
        hunt_decommissioned: list[dict[str, Any]] = []
        hunt_pending: list[dict[str, Any]] = []
        hunt_not_deployed: list[dict[str, Any]] = []
        indexed_path = hunt_path_index.get(hunt_id.upper())
        deploy_blockers = (
            live_deploy_blockers(
                workspace, hunt_id, hunt_path=indexed_path, env_fields=cached_env_fields
            )
            if lifecycle.get("found")
            else []
        )

        for r in results:
            status = r.get("status")
            tgt = str(r.get("target") or "unknown").lower()
            fname = str(r.get("file") or "")
            ver_status = tracked_statuses.get((hunt_id.upper(), tgt, fname), "active")
            is_query_decommissioned = (ver_status in ("decommissioned", "retired")) or is_retired

            if status == "missing_remote":
                if is_query_decommissioned:
                    # Clean/expected decommissioning: rule was intentionally removed from SIEM
                    r["status"] = "decommissioned"
                    r["is_decommissioned"] = True
                    r["detail"] = f"Decommissioned (hunt_status={lifecycle.get('status')})"
                    decommissioned_count += 1
                    hunt_decommissioned.append(r)
                elif deploy_blockers:
                    # Live push is intentionally gated (e.g. planning/unvalidated); do not
                    # alarm as an actionable remote deletion.
                    r["status"] = "not_deployed"
                    r["detail"] = f"Not deployed ({'; '.join(deploy_blockers)})"
                    not_deployed_count += 1
                    hunt_not_deployed.append(r)
                else:
                    missing_count += 1
                    hunt_missing.append(r)
            elif status == "in_sync":
                if is_retired:
                    # Anomaly: Hunt is marked retired in git, but Saved Search is still active in SIEM!
                    r["status"] = "pending_decommission"
                    r["detail"] = "Hunt retired in git, but rule is still active on remote SIEM"
                    pending_decommission_count += 1
                    hunt_pending.append(r)
                else:
                    in_sync_count += 1
            elif dry_run and status == "dry_run":
                if is_retired:
                    # No remote SIEM was queried during dry-run; do not report a live
                    # decommission anomaly solely because local files exist in git.
                    r["status"] = "decommissioned"
                    r["is_decommissioned"] = True
                    r["detail"] = (
                        f"Dry-run: hunt retired in git (remote SIEM not queried; "
                        f"hunt_status={lifecycle.get('status')})"
                    )
                    decommissioned_count += 1
                    hunt_decommissioned.append(r)
                else:
                    in_sync_count += 1
            elif status == "drift_detected":
                if is_retired:
                    r["status"] = "pending_decommission"
                    r["detail"] = "Hunt retired in git, but rule is still active on remote SIEM"
                    pending_decommission_count += 1
                    hunt_pending.append(r)
                else:
                    drifted_count += 1
                    hunt_drifted.append(r)
            elif status == "error":
                error_count += 1

        if hunt_drifted:
            drifted_by_hunt[hunt_id] = hunt_drifted
        if hunt_missing:
            missing_by_hunt[hunt_id] = hunt_missing
        if hunt_decommissioned:
            decommissioned_by_hunt[hunt_id] = hunt_decommissioned
        if hunt_pending:
            pending_decommission_by_hunt[hunt_id] = hunt_pending
        if hunt_not_deployed:
            not_deployed_by_hunt[hunt_id] = hunt_not_deployed

        hunt_watermarks[hunt_id] = {
            "mtime_ns": mtime_ns,
            "clean": _hunt_results_are_clean(results),
            "reused": reused,
        }

    report = {
        "total_hunts": len(all_hunts),
        "total_queries": total_queries,
        "in_sync_count": in_sync_count,
        "decommissioned_count": decommissioned_count,
        "pending_decommission_count": pending_decommission_count,
        "not_deployed_count": not_deployed_count,
        "drifted_count": drifted_count,
        "missing_count": missing_count,
        "error_count": error_count,
        "skipped_unchanged": skipped_unchanged,
        "hunts": all_hunts,
        "drifted_by_hunt": drifted_by_hunt,
        "missing_by_hunt": missing_by_hunt,
        "decommissioned_by_hunt": decommissioned_by_hunt,
        "pending_decommission_by_hunt": pending_decommission_by_hunt,
        "not_deployed_by_hunt": not_deployed_by_hunt,
        "hunt_lifecycles": hunt_lifecycles,
        "hunt_watermarks": hunt_watermarks,
        "audited_at": datetime.now(UTC).isoformat(),
        "dry_run": dry_run,
    }

    try:
        save_drift_state(workspace, report)
    except Exception as exc:
        log.warning("Could not persist drift state cache: %s", exc)

    try:
        record_audit_sweep(workspace, report, trigger=trigger, target_filter=target)
    except Exception as exc:
        log.warning("Could not record drift audit sweep in SQLite: %s", exc)

    return report


def reconcile_hunt_queries(
    workspace: Path,
    hunt_id: str,
    target: str | None = None,
    dry_run: bool = True,
    force: bool = False,
    actor: str = "cli",
) -> list[dict[str, Any]]:
    """Reconcile drifted or missing queries for a hunt back to the git-authoritative definitions.

    Args:
        workspace: Path to the root Hecate workspace.
        hunt_id: Target hunt ID (e.g. 'H-0007').
        target: Optional platform filter (e.g. 'splunk_spl').
        dry_run: When True, simulates the reconciliation push without mutating remote SIEM.
        force: If True, redeploys all queries regardless of current sync status.
        actor: Actor initiating the reconciliation ('cli', 'daemon', 'slack:<user>').

    Returns:
        List of reconciliation outcomes for each query.
    """
    from hecate_agent.api import get_query_deployer

    from hecate_runner.deploy_safety import assert_live_deploy_allowed
    from hecate_runner.work_locks import siem_mutate_lock

    reconciliation_results: list[dict[str, Any]] = []
    with siem_mutate_lock(workspace, dry_run=dry_run):
        query_dir = query_directory(workspace, hunt_id)
        if not query_dir.exists():
            log.warning("Query directory not found for %s at %s", hunt_id, query_dir)
            return []

        if get_hunt_lifecycle(workspace, hunt_id).get("is_retired"):
            log.info("Skipping reconciliation for retired hunt %s", hunt_id)
            return []

        if not dry_run:
            assert_live_deploy_allowed(workspace, hunt_id)

        # Capture the query text and deployment identity before issuing any requests.
        queries = load_hunt_queries(
            workspace, hunt_id, dry_run=dry_run, target=target, role="write"
        )
        if not queries:
            return []
        filter_reads = (
            not dry_run and target is None and should_filter_wildcard_targets(role="read")
        )

        with get_query_deployer() as deployer:
            repairs = []
            for query in queries:
                prev_status = "unknown"
                if not filter_reads or target_has_credentials(query.target, role="read"):
                    current = sync_query_snapshot(
                        query, hunt_id, dry_run=dry_run, deployer=deployer
                    )
                    prev_status = current.get("status", "unknown")
                if force or prev_status not in {"in_sync", "dry_run", "decommissioned"}:
                    repairs.append((query, prev_status))

            for query, prev_status in repairs:
                deploy_res = deploy_query_snapshot(
                    query, hunt_id, dry_run=dry_run, deployer=deployer
                )
                post_status = "in_sync" if dry_run else "reconciled"
                detail = deploy_res.get("detail", "")
                ok = deploy_res.get("ok", False)

                if not dry_run and ok:
                    sync_check = sync_query_snapshot(
                        query, hunt_id, dry_run=False, deployer=deployer
                    )
                    post_status = sync_check.get("status", "in_sync")
                    if sync_check.get("ok"):
                        detail = f"Successfully reconciled and verified in sync with {query.target}"

                rec_outcome = {
                    "file": query.path.name,
                    "target": query.target,
                    "remote_id": deploy_res.get("remote_id"),
                    "previous_status": prev_status,
                    "status": post_status,
                    "ok": ok and (post_status in {"in_sync", "dry_run", "reconciled"}),
                    "detail": detail,
                    "request_summary": deploy_res.get("request_summary", {}),
                }
                reconciliation_results.append(rec_outcome)

                if not dry_run:
                    try:
                        record_reconciliation_event(
                            workspace=workspace,
                            hunt_id=hunt_id,
                            rec_result=rec_outcome,
                            query_content=query.text,
                            actor=actor,
                        )
                    except Exception as exc:
                        log.warning("Could not record reconciliation event in SQLite: %s", exc)

    return reconciliation_results


def reconcile_all_drifted_queries(
    workspace: Path,
    target: str | None = None,
    dry_run: bool = True,
    actor: str = "cli",
    audit: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Audit the workspace and automatically reconcile all detected query drift and missing rules.

    Args:
        workspace: Path to the root Hecate workspace.
        target: Optional platform filter.
        dry_run: When True, simulates the reconciliation.
        actor: Actor initiating the reconciliation ('cli', 'daemon', 'slack:<user>').
        audit: Optional precomputed ``audit_workspace_queries`` report to avoid a duplicate sweep.

    Returns:
        Aggregated reconciliation summary.
    """
    if audit is None:
        audit = audit_workspace_queries(workspace, target=target, dry_run=dry_run, trigger=actor)
    hunts_to_reconcile = set(audit.get("drifted_by_hunt", {}).keys()) | set(
        audit.get("missing_by_hunt", {}).keys()
    )

    from hecate_runner.deploy_safety import DeployBlockedError

    reconciled_by_hunt: dict[str, list[dict[str, Any]]] = {}
    total_reconciled = 0
    total_failed = 0
    total_blocked = 0

    for hunt_id in sorted(hunts_to_reconcile):
        try:
            results = reconcile_hunt_queries(
                workspace, hunt_id, target=target, dry_run=dry_run, actor=actor
            )
        except DeployBlockedError as exc:
            log.warning(
                "Skipping live SIEM reconcile for %s: %s",
                hunt_id,
                "; ".join(exc.reasons),
            )
            total_blocked += 1
            reconciled_by_hunt[hunt_id] = [
                {
                    "ok": False,
                    "status": "blocked",
                    "previous_status": "blocked",
                    "detail": str(exc),
                    "target": target or "all",
                    "file": "",
                }
            ]
            total_failed += 1
            continue
        if results:
            reconciled_by_hunt[hunt_id] = results
            for r in results:
                if r.get("ok"):
                    total_reconciled += 1
                else:
                    total_failed += 1

    return {
        "hunts_count": len(reconciled_by_hunt),
        "total_reconciled": total_reconciled,
        "total_failed": total_failed,
        "total_blocked": total_blocked,
        "by_hunt": reconciled_by_hunt,
        "dry_run": dry_run,
        "reconciled_at": datetime.now(UTC).isoformat(),
    }


def decommission_hunt_queries(
    workspace: Path,
    hunt_id: str,
    dry_run: bool = True,
    target: str | None = None,
    reason: str = "Decommissioned via Query Lifecycle Management",
    actor: str = "analyst",
    retire_hunt: bool = False,
) -> dict[str, Any]:
    """Decommission and undeploy queries for a hunt from target SIEM/EDR platforms.

    Updates query version state to 'decommissioned', records decommissioning provenance
    and sign-off in drift_events, and optionally transitions the hunt lifecycle in frontmatter
    to 'retired'.

    Args:
        workspace: Path to the root Hecate workspace.
        hunt_id: Hunt identifier (e.g. 'H-0011') or 'all'.
        dry_run: When True, simulates the undeployment and database update.
        target: Optional platform filter (e.g. 'splunk_spl').
        reason: Analyst rationale for decommissioning.
        actor: Analyst or system signing off on decommissioning.
        retire_hunt: If True, marks the hunt frontmatter lifecycle as 'retired'.

    Returns:
        Structured decommissioning summary dict.
    """
    queries_root = workspace / "queries"
    if hunt_id.lower() == "all":
        hunts = list_query_hunt_ids(queries_root)
    else:
        if not is_valid_hunt_id(hunt_id):
            raise ValueError(f"Invalid hunt ID: {hunt_id!r}")
        hunts = [hunt_id]

    all_results: list[dict[str, Any]] = []
    total_queries = 0
    total_decommissioned = 0
    now_iso = datetime.now(UTC).isoformat()

    from hecate_runner.work_locks import siem_mutate_lock

    conn = init_drift_db(workspace)
    try:
        with siem_mutate_lock(workspace, dry_run=dry_run):
            for h_id in hunts:
                if not dry_run and retire_hunt:
                    try:
                        set_hunt_lifecycle(
                            workspace=workspace,
                            hunt_id=h_id,
                            new_status="retired",
                            reason=reason,
                            actor=actor,
                        )
                    except Exception as exc:
                        log.warning("Could not update lifecycle to retired for %s: %s", h_id, exc)

                undeployments = undeploy_queries_for_hunt(
                    workspace=workspace,
                    hunt_id=h_id,
                    dry_run=dry_run,
                    target=target,
                )

                for res in undeployments:
                    total_queries += 1
                    f_name = str(res.get("file", ""))
                    tgt = str(res.get("target", "unknown")).lower()
                    rem_id = str(res.get("remote_id") or "")
                    ok = res.get("ok", False)

                    if ok:
                        total_decommissioned += 1

                    res_record = {
                        "hunt_id": h_id,
                        "file": f_name,
                        "target": tgt,
                        "remote_id": rem_id,
                        "status": res.get("status"),
                        "ok": ok,
                        "detail": res.get("detail", ""),
                        "reason": reason,
                        "actor": actor,
                        "retired_hunt": retire_hunt,
                    }
                    all_results.append(res_record)

                    if not dry_run and ok:
                        record_undeployment(
                            conn,
                            hunt_id=h_id,
                            target=tgt,
                            file_name=f_name,
                            remote_id=rem_id,
                            timestamp=now_iso,
                            reason=reason,
                            actor=actor,
                            retire_hunt=retire_hunt,
                        )
    finally:
        conn.close()

    summary = {
        "hunt_id": hunt_id,
        "total_hunts": len(hunts),
        "total_queries": total_queries,
        "total_decommissioned": total_decommissioned,
        "dry_run": dry_run,
        "reason": reason,
        "actor": actor,
        "retired_hunt": retire_hunt,
        "decommissioned_at": now_iso,
        "results": all_results,
    }

    # Live undeploy leaves local mtimes unchanged; clear watermarks so the refresh
    # (and later audit-siem runs) re-check remotes instead of reporting stale in_sync.
    if not dry_run:
        for h_id in hunts:
            if any(r.get("ok") and r.get("hunt_id") == h_id for r in all_results):
                try:
                    invalidate_hunt_drift_watermark(workspace, h_id)
                except Exception as exc:
                    log.warning("Could not invalidate drift watermark for %s: %s", h_id, exc)

    # Refresh audit state cache
    try:
        audit_workspace_queries(
            workspace, target=target, dry_run=dry_run, trigger=f"decommission:{actor}"
        )
    except Exception as exc:
        log.warning("Could not refresh drift state after decommissioning: %s", exc)

    return summary


def build_siem_markdown_report(
    report: dict[str, Any],
    title: str = "SIEM Detection-as-Code GitOps Report",
    trigger: str = "ci",
) -> str:
    """Generate a clean, GitHub Flavored Markdown report from an audit report.

    Suitable for PR comments, GITHUB_STEP_SUMMARY, and issue bodies.
    """
    total_h = report.get("total_hunts", 0)
    total_q = report.get("total_queries", 0)
    in_sync = report.get("in_sync_count", 0)
    decommissioned = report.get("decommissioned_count", 0)
    pending_decom = report.get("pending_decommission_count", 0)
    not_deployed = report.get("not_deployed_count", 0)
    drifted = report.get("drifted_count", 0)
    missing = report.get("missing_count", 0)
    errors = report.get("error_count", 0)
    dry_run = report.get("dry_run", True)
    audited_at = str(report.get("audited_at") or datetime.now(UTC).isoformat())

    active_q = max(1, total_q - decommissioned - not_deployed)
    sync_pct = round((in_sync / active_q) * 100.0, 1) if total_q > 0 else 100.0
    if sync_pct > 100.0:
        sync_pct = 100.0
    mode_str = "Simulated (Dry-Run)" if dry_run else "Live SIEM API"

    if drifted > 0:
        badge = f"⚠️ **DRIFT DETECTED** ({drifted} {'query' if drifted == 1 else 'queries'})"
    elif pending_decom > 0:
        badge = (
            f"⚠️ **DECOMMISSION PENDING** ({pending_decom} "
            f"{'query' if pending_decom == 1 else 'queries'})"
        )
    elif missing > 0:
        badge = f"⚠️ **MISSING ON REMOTE** ({missing} {'query' if missing == 1 else 'queries'})"
    elif errors > 0:
        badge = f"❌ **AUDIT ERRORS** ({errors} error{'s' if errors != 1 else ''})"
    elif total_q > 0:
        badge = "✅ **IN SYNC (100%)**"
    else:
        badge = "⚪ **STANDBY (0 queries)**"

    lines = [
        f"## 🛡️ {title}",
        "",
        f"> **Status:** {badge} | **Mode:** `{mode_str}` | **Audited At:** `{audited_at[:19].replace('T', ' ')} UTC`",
        "",
        "### 📊 Detection Sync Overview",
        "",
        "| Metric | Count | Ratio / Health |",
        "| :--- | :---: | :--- |",
        f"| **Total Hunts** | `{total_h}` | Monitored threat hunts |",
        f"| **Total Queries** | `{total_q}` | Transpiled query files |",
        f"| **In Sync** | `{in_sync}` | `{sync_pct}%` matching git HEAD |",
        f"| **Decommissioned** | `{decommissioned}` | Cleanly decommissioned/archived |",
        *(
            [
                f"| **Not Deployed (Planning/Blocked)** | `{not_deployed}` | Excluded from live SIEM deploy |"
            ]
            if not_deployed > 0
            else []
        ),
        f"| **Pending Decommission** | `{pending_decom}` | {'⚠️ Active query on remote for retired hunt' if pending_decom > 0 else '🟢 None'} |",
        f"| **Drifted** | `{drifted}` | {'⚠️ Needs reconciliation' if drifted > 0 else '🟢 Zero drift'} |",
        f"| **Missing on Remote** | `{missing}` | {'⚠️ Unindexed on target SIEM' if missing > 0 else '🟢 All deployed'} |",
        f"| **Errors** | `{errors}` | {'❌ API or transpilation error' if errors > 0 else '🟢 None'} |",
        "",
    ]

    target_counts: dict[str, dict[str, int]] = {}
    for results in report.get("hunts", {}).values():
        for res in results:
            tgt = str(res.get("target") or "unknown")
            st = str(res.get("status") or "unknown")
            if tgt not in target_counts:
                target_counts[tgt] = {
                    "total": 0,
                    "in_sync": 0,
                    "decommissioned": 0,
                    "not_deployed": 0,
                    "drifted": 0,
                    "missing": 0,
                    "error": 0,
                }
            target_counts[tgt]["total"] += 1
            if st in ("in_sync", "dry_run"):
                target_counts[tgt]["in_sync"] += 1
            elif st == "decommissioned":
                target_counts[tgt]["decommissioned"] += 1
            elif st == "not_deployed":
                target_counts[tgt]["not_deployed"] += 1
            elif st == "drift_detected":
                target_counts[tgt]["drifted"] += 1
            elif st == "missing_remote":
                target_counts[tgt]["missing"] += 1
            elif st == "error":
                target_counts[tgt]["error"] += 1

    if target_counts:
        lines.extend(
            [
                "### 🎯 Target Platform Breakdown",
                "",
                "| Target Backend | Total Queries | In Sync | Decommissioned | Drifted | Missing | Health |",
                "| :--- | :---: | :---: | :---: | :---: | :---: | :--- |",
            ]
        )
        for tgt, counts in sorted(target_counts.items()):
            active_tgt = max(1, counts["total"] - counts["decommissioned"] - counts["not_deployed"])
            h_pct = round((counts["in_sync"] / active_tgt) * 100, 1) if active_tgt > 0 else 100.0
            if counts["drifted"] > 0:
                h_badge = "🔴 Drifted"
            elif counts["missing"] > 0:
                h_badge = "🟡 Missing"
            else:
                h_badge = "🟢 In Sync"
            lines.append(
                f"| `{tgt}` | `{counts['total']}` | `{counts['in_sync']}` | `{counts['decommissioned']}` | `{counts['drifted']}` | `{counts['missing']}` | {h_badge} (`{h_pct}%`) |"
            )
        lines.append("")

    pending_by_hunt = report.get("pending_decommission_by_hunt", {})
    if pending_by_hunt:
        lines.extend(
            [
                "### ⚠️ Pending Remote Decommissioning (Retired Hunts with Active Queries)",
                "",
                "> ⚠️ *The following queries belong to retired hunts but remain active on remote SIEM consoles:*",
                "",
            ]
        )
        for hunt_id, res_list in sorted(pending_by_hunt.items()):
            for res in res_list:
                file_name = res.get("file", "")
                tgt = res.get("target", "")
                remote_id = res.get("remote_id", "")
                lines.append(
                    f"- ⚠️ **{hunt_id} / {tgt}**: `{file_name}` (Remote ID: `{remote_id}`) — Run `hecate-runner decommission-queries {hunt_id} --live` to cleanly remove."
                )
        lines.append("")

    drifted_by_hunt = report.get("drifted_by_hunt", {})
    if drifted_by_hunt:
        lines.extend(
            [
                "### 🔍 Drift Inspection & AST Diff",
                "",
                "> ⚠️ *The following queries on remote SIEM consoles have drifted from local git repository source code:*",
                "",
            ]
        )
        for hunt_id, res_list in sorted(drifted_by_hunt.items()):
            for res in res_list:
                file_name = res.get("file", "")
                tgt = res.get("target", "")
                remote_id = res.get("remote_id", "")
                diff = res.get("drift_diff", "")
                lines.extend(
                    [
                        "<details>",
                        f"<summary><b>⚠️ {hunt_id} / {tgt}: <code>{file_name}</code></b> (Remote ID: <code>{remote_id}</code>)</summary>",
                        "",
                        "```diff",
                        diff or "- Local and remote queries differ in AST syntax or query options",
                        "```",
                        "",
                        "</details>",
                        "",
                    ]
                )
    else:
        lines.extend(
            [
                "### 🔍 Drift Inspection",
                "",
                "> ✅ **All deployed SIEM queries match git-authoritative AST and search definitions.** No active drift detected across targets.",
                "",
            ]
        )

    lines.extend(
        [
            "---",
            f"*Report generated by Hecate GitOps Detection Pipeline (trigger: `{trigger}`).*",
        ]
    )

    return "\n".join(lines)
