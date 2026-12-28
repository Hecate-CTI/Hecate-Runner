"""Storage for SIEM audit state, query versions, drift, and detection proof."""

from __future__ import annotations

import hashlib
import json
import logging
import sqlite3
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from hecate_agent.core.atomic_write import atomic_write_text
from hecate_agent.core.sqlite_utils import connect_sqlite, connect_sqlite_ro

from hecate_runner.workspace_paths import normalize_hunt_id

log = logging.getLogger(__name__)

_drift_db_initialized: set[Path] = set()


def get_tracked_query_statuses(workspace: Path) -> dict[tuple[str, str, str], str]:
    """Retrieve the latest deployment/lifecycle status for all queries from drift_history.db.

    Returns:
        Mapping of (hunt_id, target, file_name) -> status ('active', 'decommissioned', etc.)
    """
    db_path = get_drift_db_path(workspace)
    if not db_path.exists():
        return {}

    conn = connect_sqlite_ro(db_path)
    conn.row_factory = sqlite3.Row
    try:
        with conn:
            rows = conn.execute(
                """
                SELECT qv.hunt_id, qv.target, qv.file_name, qv.status
                FROM query_versions qv
                INNER JOIN (
                    SELECT hunt_id, target, file_name, MAX(version) as max_ver
                    FROM query_versions
                    GROUP BY hunt_id, target, file_name
                ) latest ON qv.hunt_id = latest.hunt_id
                       AND qv.target = latest.target
                       AND qv.file_name = latest.file_name
                       AND qv.version = latest.max_ver
                """
            ).fetchall()
            return {
                (r["hunt_id"].upper(), r["target"].lower(), r["file_name"]): r["status"]
                for r in rows
            }
    except Exception as exc:
        log.debug("Could not retrieve tracked query statuses: %s", exc)
        return {}
    finally:
        conn.close()


def save_drift_state(workspace: Path, state_data: dict[str, Any]) -> Path:
    """Persist latest drift audit state cache under .hecate/siem/drift_state.json."""
    cache_path = workspace / ".hecate" / "siem" / "drift_state.json"
    cache_path.parent.mkdir(parents=True, exist_ok=True)
    atomic_write_text(cache_path, json.dumps(state_data, indent=2))
    return cache_path


def load_drift_state(workspace: Path) -> dict[str, Any] | None:
    """Load cached drift state from .hecate/siem/drift_state.json if available."""
    cache_path = workspace / ".hecate" / "siem" / "drift_state.json"
    if not cache_path.exists():
        return None
    try:
        cached: dict[str, Any] = json.loads(cache_path.read_text(encoding="utf-8"))
        return cached
    except Exception as exc:
        log.warning("Failed to read drift state file at %s: %s", cache_path, exc)
        return None


def invalidate_hunt_drift_watermark(workspace: Path, hunt_id: str) -> bool:
    """Drop a hunt's cached clean audit results so the next audit re-checks remotes.

    Live undeploy deletes remote saved searches without changing local query mtimes.
    Without this, ``audit-siem`` can watermark-skip the hunt (``reused: true``) and
    keep reporting ``in_sync``. Operators can still force a full re-sync with
    ``audit-siem --force``.

    Returns True when cached state was present and updated.
    """
    try:
        normalized = normalize_hunt_id(hunt_id)
    except ValueError:
        return False

    state = load_drift_state(workspace)
    if not state:
        return False

    watermarks = dict(state.get("hunt_watermarks") or {})
    hunts = dict(state.get("hunts") or {})
    changed = False

    for key in list(watermarks):
        if str(key).upper() == normalized:
            del watermarks[key]
            changed = True
    for key in list(hunts):
        if str(key).upper() == normalized:
            del hunts[key]
            changed = True

    if not changed:
        return False

    state["hunt_watermarks"] = watermarks
    state["hunts"] = hunts
    save_drift_state(workspace, state)
    log.info("Invalidated drift watermark cache for %s after undeploy", normalized)
    return True


def get_drift_db_path(workspace: Path) -> Path:
    """Return path to SQLite drift history database."""
    return workspace / ".hecate" / "siem" / "drift_history.db"


def init_drift_db(workspace: Path) -> sqlite3.Connection:
    """Initialize and return SQLite connection for SIEM drift history and versioning."""
    db_path = get_drift_db_path(workspace)
    resolved = db_path.resolve()
    conn: sqlite3.Connection = connect_sqlite(db_path)
    if resolved not in _drift_db_initialized or not db_path.exists():
        with conn:
            conn.executescript(
                """
            CREATE TABLE IF NOT EXISTS audit_sweeps (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                total_hunts INTEGER NOT NULL,
                total_queries INTEGER NOT NULL,
                in_sync_count INTEGER NOT NULL,
                decommissioned_count INTEGER NOT NULL DEFAULT 0,
                not_deployed_count INTEGER NOT NULL DEFAULT 0,
                drifted_count INTEGER NOT NULL,
                missing_count INTEGER NOT NULL,
                error_count INTEGER NOT NULL,
                dry_run INTEGER NOT NULL,
                target TEXT,
                trigger TEXT NOT NULL DEFAULT 'cli'
            );

            CREATE TABLE IF NOT EXISTS drift_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                sweep_id INTEGER,
                timestamp TEXT NOT NULL,
                hunt_id TEXT NOT NULL,
                target TEXT NOT NULL,
                file_name TEXT NOT NULL,
                remote_id TEXT,
                event_type TEXT NOT NULL,
                previous_status TEXT,
                new_status TEXT,
                local_query TEXT,
                remote_query TEXT,
                drift_diff TEXT,
                detail TEXT,
                actor TEXT NOT NULL DEFAULT 'system',
                FOREIGN KEY (sweep_id) REFERENCES audit_sweeps(id) ON DELETE SET NULL
            );

            CREATE TABLE IF NOT EXISTS query_versions (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                hunt_id TEXT NOT NULL,
                target TEXT NOT NULL,
                file_name TEXT NOT NULL,
                remote_id TEXT NOT NULL,
                version INTEGER NOT NULL DEFAULT 1,
                query_hash TEXT NOT NULL,
                query_content TEXT NOT NULL,
                deployed_at TEXT NOT NULL,
                deployed_by TEXT NOT NULL DEFAULT 'system',
                status TEXT NOT NULL DEFAULT 'active'
            );

            CREATE INDEX IF NOT EXISTS idx_drift_events_hunt_id ON drift_events(hunt_id);
            CREATE INDEX IF NOT EXISTS idx_drift_events_target ON drift_events(target);
            CREATE INDEX IF NOT EXISTS idx_drift_events_timestamp ON drift_events(timestamp);
            CREATE INDEX IF NOT EXISTS idx_drift_events_type ON drift_events(event_type);
            CREATE INDEX IF NOT EXISTS idx_audit_sweeps_timestamp ON audit_sweeps(timestamp);
            CREATE INDEX IF NOT EXISTS idx_query_versions_lookup ON query_versions(hunt_id, target, file_name);
            CREATE INDEX IF NOT EXISTS idx_query_versions_covering ON query_versions(hunt_id, target, file_name, version DESC, status);

            CREATE TABLE IF NOT EXISTS detection_validations (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                hunt_id TEXT NOT NULL,
                technique_id TEXT NOT NULL,
                ability_id TEXT,
                bas_provider TEXT NOT NULL,
                siem_backend TEXT NOT NULL,
                status TEXT NOT NULL,
                rule_triggered INTEGER NOT NULL,
                telemetry_arrived INTEGER NOT NULL,
                detection_latency_sec REAL,
                matched_events_count INTEGER NOT NULL,
                query_used TEXT,
                search_job_id TEXT,
                detonation_time_utc TEXT NOT NULL,
                notes TEXT
            );

            CREATE INDEX IF NOT EXISTS idx_detection_validations_hunt ON detection_validations(hunt_id);
            CREATE INDEX IF NOT EXISTS idx_detection_validations_technique ON detection_validations(technique_id);
            CREATE INDEX IF NOT EXISTS idx_detection_validations_timestamp ON detection_validations(timestamp);
            """
            )

        # Backwards-compatible schema migration
        for sweep_col in (
            "decommissioned_count INTEGER NOT NULL DEFAULT 0",
            "not_deployed_count INTEGER NOT NULL DEFAULT 0",
        ):
            try:
                with conn:
                    conn.execute(f"ALTER TABLE audit_sweeps ADD COLUMN {sweep_col}")
            except sqlite3.OperationalError:
                pass

        # Existing rows have no authoritative alert proof. Preserve their
        # history without counting them as verified alert firings.
        alert_columns = {
            "siem_alert_fired": "INTEGER NOT NULL DEFAULT 0",
            "query_match_latency_sec": "REAL",
            "alert_search_id": "TEXT NOT NULL DEFAULT ''",
            "alert_name": "TEXT NOT NULL DEFAULT ''",
            "alert_time_utc": "TEXT NOT NULL DEFAULT ''",
        }
        with conn:
            existing = {row[1] for row in conn.execute("PRAGMA table_info(detection_validations)")}
            for column, declaration in alert_columns.items():
                if column not in existing:
                    conn.execute(
                        f"ALTER TABLE detection_validations ADD COLUMN {column} {declaration}"
                    )

        _drift_db_initialized.add(resolved)

    return conn


def record_audit_sweep(
    workspace: Path,
    report: dict[str, Any],
    trigger: str = "cli",
    target_filter: str | None = None,
) -> int:
    """Record an audit sweep and associated drift/missing/decommission events into SQLite history."""
    conn = init_drift_db(workspace)
    now_iso = report.get("audited_at") or datetime.now(UTC).isoformat()
    try:
        with conn:
            cur = conn.execute(
                """
                INSERT INTO audit_sweeps (
                    timestamp, total_hunts, total_queries, in_sync_count,
                    decommissioned_count, not_deployed_count, drifted_count, missing_count, error_count, dry_run, target, trigger
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    now_iso,
                    report.get("total_hunts", 0),
                    report.get("total_queries", 0),
                    report.get("in_sync_count", 0),
                    report.get("decommissioned_count", 0),
                    report.get("not_deployed_count", 0),
                    report.get("drifted_count", 0),
                    report.get("missing_count", 0),
                    report.get("error_count", 0),
                    1 if report.get("dry_run") else 0,
                    target_filter,
                    trigger,
                ),
            )
            sweep_id = cur.lastrowid or 0

            event_rows: list[tuple[Any, ...]] = []
            for hunt_id, items in report.get("drifted_by_hunt", {}).items():
                for item in items:
                    event_rows.append(
                        (
                            sweep_id,
                            now_iso,
                            hunt_id,
                            item.get("target", "unknown"),
                            item.get("file", ""),
                            item.get("remote_id"),
                            "drift_detected",
                            "drift_detected",
                            "drift_detected",
                            item.get("local_query"),
                            item.get("remote_query"),
                            item.get("drift_diff"),
                            item.get("detail"),
                            trigger,
                        )
                    )
            for hunt_id, items in report.get("missing_by_hunt", {}).items():
                for item in items:
                    event_rows.append(
                        (
                            sweep_id,
                            now_iso,
                            hunt_id,
                            item.get("target", "unknown"),
                            item.get("file", ""),
                            item.get("remote_id"),
                            "missing_remote",
                            "missing_remote",
                            "missing_remote",
                            item.get("local_query"),
                            None,
                            None,
                            item.get("detail"),
                            trigger,
                        )
                    )
            for hunt_id, items in report.get("pending_decommission_by_hunt", {}).items():
                for item in items:
                    event_rows.append(
                        (
                            sweep_id,
                            now_iso,
                            hunt_id,
                            item.get("target", "unknown"),
                            item.get("file", ""),
                            item.get("remote_id"),
                            "pending_decommission",
                            "active",
                            "pending_decommission",
                            item.get("local_query"),
                            item.get("remote_query"),
                            item.get("drift_diff"),
                            item.get("detail", "Hunt retired but rule active on SIEM"),
                            trigger,
                        )
                    )
            if event_rows:
                conn.executemany(
                    """
                    INSERT INTO drift_events (
                        sweep_id, timestamp, hunt_id, target, file_name,
                        remote_id, event_type, previous_status, new_status,
                        local_query, remote_query, drift_diff, detail, actor
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    event_rows,
                )
        return sweep_id
    finally:
        conn.close()


def prune_drift_history(workspace: Path, *, retention_days: int = 90) -> int:
    """Delete audit_sweeps and drift_events older than retention_days."""
    if retention_days <= 0 or not get_drift_db_path(workspace).exists():
        return 0
    cutoff = (datetime.now(UTC) - timedelta(days=retention_days)).isoformat()
    conn = init_drift_db(workspace)
    try:
        with conn:
            events_cur = conn.execute("DELETE FROM drift_events WHERE timestamp < ?", (cutoff,))
            sweeps_cur = conn.execute("DELETE FROM audit_sweeps WHERE timestamp < ?", (cutoff,))
            return int((events_cur.rowcount or 0) + (sweeps_cur.rowcount or 0))
    except sqlite3.Error as exc:
        log.debug("Could not prune drift history: %s", exc)
        return 0
    finally:
        conn.close()


def record_query_version(
    workspace: Path,
    hunt_id: str,
    target: str,
    file_name: str,
    query_content: str,
    remote_id: str,
    deployed_by: str = "cli",
) -> int:
    """Record a deployed query version in query_versions.

    Returns the assigned version number.
    """
    conn = init_drift_db(workspace)
    q_hash = hashlib.sha256(query_content.strip().encode("utf-8")).hexdigest()
    now_iso = datetime.now(UTC).isoformat()

    try:
        with conn:
            cur = conn.execute(
                """
                SELECT version, query_hash, remote_id, status FROM query_versions
                WHERE hunt_id = ? AND target = ? AND file_name = ?
                ORDER BY version DESC LIMIT 1
                """,
                (hunt_id, target, file_name),
            )
            row = cur.fetchone()
            if row:
                version, latest_hash, latest_remote_id, latest_status = row
                latest_version = int(version)
                if (
                    latest_hash == q_hash
                    and latest_remote_id == remote_id
                    and latest_status == "active"
                ):
                    return latest_version
                new_version = latest_version + 1
            else:
                new_version = 1

            conn.execute(
                """
                INSERT INTO query_versions (
                    hunt_id, target, file_name, remote_id, version,
                    query_hash, query_content, deployed_at, deployed_by, status
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    hunt_id,
                    target,
                    file_name,
                    remote_id,
                    new_version,
                    q_hash,
                    query_content.strip(),
                    now_iso,
                    deployed_by,
                    "active",
                ),
            )
        return new_version
    finally:
        conn.close()


def record_reconciliation_event(
    workspace: Path,
    hunt_id: str,
    rec_result: dict[str, Any],
    query_content: str | None = None,
    actor: str = "cli",
) -> int:
    """Record a reconciliation outcome in drift_events and query_versions."""
    conn = init_drift_db(workspace)
    now_iso = datetime.now(UTC).isoformat()
    ok = rec_result.get("ok", False)
    event_type = "reconciled" if ok else "deploy_failed"
    target = rec_result.get("target", "unknown")
    file_name = rec_result.get("file", "")
    remote_id = rec_result.get("remote_id")

    try:
        with conn:
            cur = conn.execute(
                """
                INSERT INTO drift_events (
                    sweep_id, timestamp, hunt_id, target, file_name,
                    remote_id, event_type, previous_status, new_status,
                    local_query, remote_query, drift_diff, detail, actor
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    None,
                    now_iso,
                    hunt_id,
                    target,
                    file_name,
                    remote_id,
                    event_type,
                    rec_result.get("previous_status"),
                    rec_result.get("status"),
                    query_content,
                    None,
                    None,
                    rec_result.get("detail"),
                    actor,
                ),
            )
            event_id = cur.lastrowid or 0
    finally:
        conn.close()

    if ok and query_content and remote_id:
        try:
            record_query_version(
                workspace=workspace,
                hunt_id=hunt_id,
                target=target,
                file_name=file_name,
                query_content=query_content,
                remote_id=remote_id,
                deployed_by=actor,
            )
        except Exception as exc:
            log.warning("Failed to record query version on reconciliation: %s", exc)

    return event_id


def record_undeployment(
    conn: sqlite3.Connection,
    *,
    hunt_id: str,
    target: str,
    file_name: str,
    remote_id: str,
    timestamp: str,
    reason: str,
    actor: str,
    retire_hunt: bool,
) -> None:
    """Record a successful removal and retire tracked versions when requested."""
    with conn:
        # Only permanent retirement should mark query_versions
        # decommissioned. Plain undeploy (retire_hunt=False) must
        # leave versions active so audit-siem reports missing_remote
        # and auto-reconcile / Slack drift alerts can heal them.
        if retire_hunt:
            cur = conn.execute(
                """
                UPDATE query_versions
                SET status = 'decommissioned'
                WHERE hunt_id = ? AND LOWER(target) = ? AND file_name = ?
                """,
                (hunt_id, target, file_name),
            )
            if cur.rowcount == 0:
                # Record baseline row if not tracked before
                conn.execute(
                    """
                    INSERT INTO query_versions (
                        hunt_id, target, file_name, remote_id, version,
                        query_hash, query_content, deployed_at, deployed_by, status
                    ) VALUES (?, ?, ?, ?, 1, '', '', ?, ?, 'decommissioned')
                    """,
                    (hunt_id, target, file_name, remote_id, timestamp, actor),
                )

        # Insert decommission/undeploy event into drift_events
        event_status = "decommissioned" if retire_hunt else "undeployed"
        conn.execute(
            """
            INSERT INTO drift_events (
                sweep_id, timestamp, hunt_id, target, file_name,
                remote_id, event_type, previous_status, new_status,
                local_query, remote_query, drift_diff, detail, actor
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                None,
                timestamp,
                hunt_id,
                target,
                file_name,
                remote_id,
                event_status,
                "active",
                event_status,
                None,
                None,
                None,
                f"{'Decommissioned' if retire_hunt else 'Undeployed'}: {reason}",
                actor,
            ),
        )


def get_drift_history(
    workspace: Path,
    hunt_id: str | None = None,
    target: str | None = None,
    event_type: str | None = None,
    limit: int = 50,
) -> list[dict[str, Any]]:
    """Retrieve historical drift and reconciliation events from SQLite."""
    db_path = get_drift_db_path(workspace)
    if not db_path.exists():
        return []
    conn = connect_sqlite_ro(db_path)
    conn.row_factory = sqlite3.Row
    query = "SELECT * FROM drift_events WHERE 1=1"
    params: list[Any] = []

    if hunt_id:
        query += " AND hunt_id = ?"
        params.append(hunt_id.upper())
    if target:
        query += " AND LOWER(target) = LOWER(?)"
        params.append(target)
    if event_type:
        query += " AND event_type = ?"
        params.append(event_type)

    query += " ORDER BY timestamp DESC, id DESC LIMIT ?"
    params.append(limit)

    try:
        with conn:
            rows = conn.execute(query, params).fetchall()
            return [dict(r) for r in rows]
    finally:
        conn.close()


def get_query_versions(
    workspace: Path,
    hunt_id: str | None = None,
    target: str | None = None,
    limit: int = 50,
) -> list[dict[str, Any]]:
    """Retrieve deployed query version history from SQLite."""
    db_path = get_drift_db_path(workspace)
    if not db_path.exists():
        return []
    conn = connect_sqlite_ro(db_path)
    conn.row_factory = sqlite3.Row
    query = "SELECT * FROM query_versions WHERE 1=1"
    params: list[Any] = []

    if hunt_id:
        query += " AND hunt_id = ?"
        params.append(hunt_id.upper())
    if target:
        query += " AND LOWER(target) = LOWER(?)"
        params.append(target)

    query += " ORDER BY deployed_at DESC, id DESC LIMIT ?"
    params.append(limit)

    try:
        with conn:
            rows = conn.execute(query, params).fetchall()
            return [dict(r) for r in rows]
    finally:
        conn.close()


def record_detection_validation(
    workspace: Path,
    hunt_id: str,
    technique_id: str,
    ability_id: str | None = None,
    bas_provider: str = "mock",
    siem_backend: str = "splunk",
    status: str = "verified_true_positive",
    rule_triggered: bool = True,
    telemetry_arrived: bool = True,
    detection_latency_sec: float | None = None,
    matched_events_count: int = 1,
    query_used: str = "",
    search_job_id: str = "",
    detonation_time_utc: str = "",
    notes: str = "",
    siem_alert_fired: bool = False,
    query_match_latency_sec: float | None = None,
    alert_search_id: str = "",
    alert_name: str = "",
    alert_time_utc: str = "",
) -> int:
    """Record a closed-loop BAS adversary emulation and SIEM alert verification result."""
    conn = init_drift_db(workspace)
    now_iso = datetime.now(UTC).isoformat()
    try:
        with conn:
            cur = conn.execute(
                """
                INSERT INTO detection_validations (
                    timestamp, hunt_id, technique_id, ability_id,
                    bas_provider, siem_backend, status, rule_triggered,
                    telemetry_arrived, detection_latency_sec, matched_events_count,
                    query_used, search_job_id, detonation_time_utc, notes,
                    siem_alert_fired, query_match_latency_sec, alert_search_id, alert_name, alert_time_utc
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    now_iso,
                    hunt_id,
                    technique_id,
                    ability_id or "",
                    bas_provider,
                    siem_backend,
                    status,
                    1 if rule_triggered else 0,
                    1 if telemetry_arrived else 0,
                    detection_latency_sec,
                    matched_events_count,
                    query_used,
                    search_job_id,
                    detonation_time_utc or now_iso,
                    notes,
                    int(siem_alert_fired),
                    query_match_latency_sec,
                    alert_search_id,
                    alert_name,
                    alert_time_utc,
                ),
            )
            return cur.lastrowid or 0
    finally:
        conn.close()


def get_detection_validations(
    workspace: Path, hunt_id: str | None = None, limit: int = 50
) -> list[dict[str, Any]]:
    """Retrieve chronological detection validation results from drift_history.db."""
    db_path = get_drift_db_path(workspace)
    if not db_path.exists():
        return []
    conn = connect_sqlite_ro(db_path)
    conn.row_factory = sqlite3.Row
    query = "SELECT * FROM detection_validations"
    params: list[Any] = []
    if hunt_id:
        query += " WHERE UPPER(hunt_id) = UPPER(?)"
        params.append(hunt_id)
    query += " ORDER BY timestamp DESC, id DESC LIMIT ?"
    params.append(limit)
    try:
        with conn:
            rows = conn.execute(query, params).fetchall()
            return [dict(r) for r in rows]
    finally:
        conn.close()


def get_siem_drift_metrics(workspace: Path, days: int = 7) -> dict[str, Any]:
    """Calculate aggregated SIEM drift metrics and operational health."""
    db_path = get_drift_db_path(workspace)
    conn = init_drift_db(workspace) if not db_path.exists() else connect_sqlite_ro(db_path)
    conn.row_factory = sqlite3.Row

    since_iso = (datetime.now(UTC) - timedelta(days=days)).isoformat()

    try:
        latest_sweep = None
        with conn:
            sweep_row = conn.execute(
                "SELECT * FROM audit_sweeps ORDER BY timestamp DESC, id DESC LIMIT 1"
            ).fetchone()
            if sweep_row:
                latest_sweep = dict(sweep_row)

        cached_state = load_drift_state(workspace)

        with conn:
            events_stats = conn.execute(
                """
                SELECT
                    COUNT(CASE WHEN event_type = 'drift_detected' THEN 1 END) as drift_count,
                    COUNT(CASE WHEN event_type = 'missing_remote' THEN 1 END) as missing_count,
                    COUNT(CASE WHEN event_type = 'reconciled' THEN 1 END) as reconciled_count,
                    COUNT(CASE WHEN event_type = 'decommissioned' THEN 1 END) as decommissioned_count,
                    COUNT(CASE WHEN event_type = 'deploy_failed' THEN 1 END) as failed_count,
                    COUNT(*) as total_events
                FROM drift_events
                WHERE timestamp >= ?
                """,
                (since_iso,),
            ).fetchone()

            sweeps_count = conn.execute(
                "SELECT COUNT(*) FROM audit_sweeps WHERE timestamp >= ?", (since_iso,)
            ).fetchone()[0]

            versions_count = conn.execute(
                "SELECT COUNT(DISTINCT hunt_id || target || file_name) FROM query_versions"
            ).fetchone()[0]

            target_breakdown = conn.execute(
                """
                SELECT target, COUNT(*) as cnt
                FROM drift_events
                WHERE event_type = 'drift_detected' AND timestamp >= ?
                GROUP BY target
                """,
                (since_iso,),
            ).fetchall()

            most_drifted = conn.execute(
                """
                SELECT hunt_id, COUNT(*) as drift_incidents
                FROM drift_events
                WHERE event_type = 'drift_detected' AND timestamp >= ?
                GROUP BY hunt_id
                ORDER BY drift_incidents DESC
                LIMIT 5
                """,
                (since_iso,),
            ).fetchall()

            columns = {row[1] for row in conn.execute("PRAGMA table_info(detection_validations)")}
            alert_proven = (
                "siem_alert_fired = 1 AND alert_search_id != '' AND alert_name != '' AND alert_time_utc != ''"
                if "siem_alert_fired" in columns
                else "0"
            )
            val_stats = conn.execute(
                f"""
                SELECT
                    COUNT(*) as total_validations,
                    COUNT(CASE WHEN status = 'verified_true_positive' AND {alert_proven} THEN 1 END) as verified_count,
                    AVG(CASE WHEN status = 'verified_true_positive' AND {alert_proven} THEN detection_latency_sec END) as avg_latency_sec
                FROM detection_validations
                WHERE timestamp >= ?
                """,
                (since_iso,),
            ).fetchone()

            latest_val = conn.execute(
                f"""
                SELECT * FROM detection_validations
                WHERE status = 'verified_true_positive' AND {alert_proven}
                ORDER BY timestamp DESC, id DESC LIMIT 1
                """
            ).fetchone()
    finally:
        conn.close()

    target_map = {r["target"]: r["cnt"] for r in target_breakdown}
    top_hunts = [{"hunt_id": r["hunt_id"], "count": r["drift_incidents"]} for r in most_drifted]

    total_queries = 0
    in_sync_count = 0
    decommissioned_count = 0
    pending_decommission_count = 0
    drifted_count = 0
    missing_count = 0
    sync_pct = 100.0
    last_audited = ""

    if latest_sweep:
        total_queries = latest_sweep.get("total_queries", 0)
        in_sync_count = latest_sweep.get("in_sync_count", 0)
        decommissioned_count = latest_sweep.get("decommissioned_count", 0)
        drifted_count = latest_sweep.get("drifted_count", 0)
        missing_count = latest_sweep.get("missing_count", 0)
        last_audited = latest_sweep.get("timestamp", "")
    elif cached_state:
        total_queries = cached_state.get("total_queries", 0)
        in_sync_count = cached_state.get("in_sync_count", 0)
        decommissioned_count = cached_state.get("decommissioned_count", 0)
        pending_decommission_count = cached_state.get("pending_decommission_count", 0)
        drifted_count = cached_state.get("drifted_count", 0)
        missing_count = cached_state.get("missing_count", 0)
        last_audited = cached_state.get("audited_at", "")

    active_queries = max(1, total_queries - decommissioned_count)
    if total_queries > 0:
        sync_pct = (in_sync_count / active_queries) * 100.0
        if sync_pct > 100.0:
            sync_pct = 100.0

    return {
        "sync_health_pct": round(sync_pct, 1),
        "total_queries": total_queries,
        "in_sync_count": in_sync_count,
        "decommissioned_count": decommissioned_count,
        "pending_decommission_count": pending_decommission_count,
        "drifted_count": drifted_count,
        "missing_count": missing_count,
        "last_audited": last_audited,
        "days_window": days,
        "sweeps_conducted": sweeps_count,
        "drift_incidents_period": events_stats["drift_count"] if events_stats else 0,
        "reconciliations_period": events_stats["reconciled_count"] if events_stats else 0,
        "decommissions_period": events_stats["decommissioned_count"] if events_stats else 0,
        "failed_reconciliations_period": events_stats["failed_count"] if events_stats else 0,
        "tracked_query_versions": versions_count,
        "target_drift_breakdown": target_map,
        "top_drifted_hunts": top_hunts,
        "bas_verified_alerts_count": val_stats["verified_count"] if val_stats else 0,
        "avg_detection_latency_sec": round(float(val_stats["avg_latency_sec"] or 0.0), 3)
        if (val_stats and val_stats["avg_latency_sec"] is not None)
        else 0.0,
        "last_detection_latency_sec": round(float(latest_val["detection_latency_sec"] or 0.0), 3)
        if (latest_val and latest_val["detection_latency_sec"] is not None)
        else 0.0,
        "last_verified_hunt": str(latest_val["hunt_id"]) if latest_val else "",
        "last_verified_technique": str(latest_val["technique_id"]) if latest_val else "",
    }
