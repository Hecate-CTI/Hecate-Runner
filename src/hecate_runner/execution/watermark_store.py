"""SQLite persistence for hunt execution watermarks and staged sweeps.

Tracks execution history, sliding lookback windows, and pending human approvals.
"""

from __future__ import annotations

import contextlib
import json
import logging
import sqlite3
import threading
import uuid
from collections.abc import Generator
from contextlib import contextmanager
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from hecate_agent.core.sqlite_utils import connect_sqlite

log = logging.getLogger(__name__)
_INIT_LOCK = threading.Lock()
_INITIALIZED_DBS: set[Path] = set()


@dataclass
class HuntExecutionWatermark:
    """Historical execution state and sliding lookback watermark for an active hunt."""

    hunt_id: str
    target_siem: str
    query_file: str
    last_executed_at: str
    last_window_start: str
    last_window_end: str
    run_count: int = 1
    last_outcome: str = "clean"
    last_matched_count: int = 0
    updated_at: str = field(default_factory=lambda: datetime.now(UTC).isoformat())

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class StagedSweep:
    """A scheduled hunt query staged for human / Slack approval before execution."""

    sweep_id: str
    hunt_id: str
    target_siem: str
    query_file: str
    query_text: str
    time_range_days: int = 1
    justification: str = ""
    staged_at: str = field(default_factory=lambda: datetime.now(UTC).isoformat())
    status: str = "pending_approval"  # pending_approval, approved, rejected, executed
    approved_by: str | None = None
    approved_at: str | None = None
    rejection_reason: str | None = None
    execution_outcome: str | None = None
    matched_count: int = 0
    composite_queries: list[dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class WatermarkStore:
    """SQLite-backed storage for execution watermarks and staged sweep approvals."""

    def __init__(self, db_path: Path):
        self.db_path = db_path
        self._init_db()

    @contextmanager
    def _connect(self) -> Generator[sqlite3.Connection, None, None]:
        conn = connect_sqlite(self.db_path)
        try:
            with conn:
                yield conn
        finally:
            conn.close()

    def _init_db(self) -> None:
        resolved = self.db_path.resolve()
        with _INIT_LOCK:
            if resolved in _INITIALIZED_DBS and self.db_path.exists():
                return
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        with self._connect() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS hunt_execution_watermarks (
                    hunt_id TEXT PRIMARY KEY,
                    target_siem TEXT NOT NULL,
                    query_file TEXT NOT NULL,
                    last_executed_at TEXT NOT NULL,
                    last_window_start TEXT NOT NULL,
                    last_window_end TEXT NOT NULL,
                    run_count INTEGER NOT NULL DEFAULT 1,
                    last_outcome TEXT NOT NULL,
                    last_matched_count INTEGER NOT NULL DEFAULT 0,
                    updated_at TEXT NOT NULL
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS hunt_staged_sweeps (
                    sweep_id TEXT PRIMARY KEY,
                    hunt_id TEXT NOT NULL,
                    target_siem TEXT NOT NULL,
                    query_file TEXT NOT NULL,
                    query_text TEXT NOT NULL,
                    time_range_days INTEGER NOT NULL,
                    justification TEXT NOT NULL,
                    staged_at TEXT NOT NULL,
                    status TEXT NOT NULL DEFAULT 'pending_approval',
                    approved_by TEXT,
                    approved_at TEXT,
                    rejection_reason TEXT,
                    execution_outcome TEXT,
                    matched_count INTEGER NOT NULL DEFAULT 0
                )
                """
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_staged_sweeps_status ON hunt_staged_sweeps(status)"
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_staged_sweeps_hunt_id ON hunt_staged_sweeps(hunt_id)"
            )
            # Old databases may already contain duplicate pending rows. Keep the
            # newest review item for each hunt/target before enforcing uniqueness.
            duplicate_groups = conn.execute(
                """
                SELECT hunt_id, target_siem, GROUP_CONCAT(sweep_id)
                FROM hunt_staged_sweeps
                WHERE status IN ('pending_approval', 'approved', 'running', 'failed')
                GROUP BY hunt_id, target_siem HAVING COUNT(*) > 1
                """
            ).fetchall()
            for hunt_id, target_siem, sweep_ids in duplicate_groups:
                ids = str(sweep_ids).split(",")
                newest = conn.execute(
                    """
                    SELECT sweep_id FROM hunt_staged_sweeps
                    WHERE hunt_id = ? AND target_siem = ?
                      AND status IN ('pending_approval', 'approved', 'running', 'failed')
                    ORDER BY staged_at DESC, rowid DESC LIMIT 1
                    """,
                    (hunt_id, target_siem),
                ).fetchone()[0]
                conn.executemany(
                    "UPDATE hunt_staged_sweeps SET status = 'superseded' WHERE sweep_id = ?",
                    ((sweep_id,) for sweep_id in ids if sweep_id != newest),
                )
            conn.execute(
                """
                CREATE UNIQUE INDEX IF NOT EXISTS idx_staged_sweeps_one_active_per_hunt
                ON hunt_staged_sweeps(hunt_id, target_siem)
                WHERE status IN ('pending_approval', 'approved', 'running', 'failed')
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS hunt_execution_findings (
                    finding_id TEXT PRIMARY KEY,
                    hunt_id TEXT NOT NULL,
                    sweep_id TEXT NOT NULL,
                    target_siem TEXT NOT NULL,
                    verdict TEXT NOT NULL,
                    confidence REAL NOT NULL,
                    summary TEXT NOT NULL,
                    rationale TEXT NOT NULL,
                    entities_json TEXT NOT NULL,
                    technique_matches_json TEXT NOT NULL,
                    recommended_action TEXT NOT NULL,
                    event_count INTEGER NOT NULL DEFAULT 0,
                    triaged_at TEXT NOT NULL
                )
                """
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_findings_hunt_id ON hunt_execution_findings(hunt_id)"
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_findings_sweep_id ON hunt_execution_findings(sweep_id)"
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_findings_triaged_at ON hunt_execution_findings(triaged_at DESC)"
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_findings_hunt_triaged_at "
                "ON hunt_execution_findings(hunt_id, triaged_at DESC)"
            )
            # Schema migrations for Phase 3 Pivot and Tuning attributes & Composite Sweeps
            for col, col_def in (
                ("pivots_json", "TEXT DEFAULT '[]'"),
                ("tuning_status", "TEXT DEFAULT 'none'"),
                ("tuning_instruction", "TEXT DEFAULT ''"),
                ("tuning_summary", "TEXT DEFAULT ''"),
            ):
                with contextlib.suppress(sqlite3.OperationalError):
                    conn.execute(f"ALTER TABLE hunt_execution_findings ADD COLUMN {col} {col_def}")

            for col, col_def in (("composite_queries_json", "TEXT DEFAULT '[]'"),):
                with contextlib.suppress(sqlite3.OperationalError):
                    conn.execute(f"ALTER TABLE hunt_staged_sweeps ADD COLUMN {col} {col_def}")
        with _INIT_LOCK:
            _INITIALIZED_DBS.add(resolved)

    def get_watermarks_map(self) -> dict[str, HuntExecutionWatermark]:
        with self._connect() as conn:
            conn.row_factory = sqlite3.Row
            rows = conn.execute("SELECT * FROM hunt_execution_watermarks").fetchall()
            return {
                str(row["hunt_id"]).upper(): HuntExecutionWatermark(
                    hunt_id=row["hunt_id"],
                    target_siem=row["target_siem"],
                    query_file=row["query_file"],
                    last_executed_at=row["last_executed_at"],
                    last_window_start=row["last_window_start"],
                    last_window_end=row["last_window_end"],
                    run_count=row["run_count"],
                    last_outcome=row["last_outcome"],
                    last_matched_count=row["last_matched_count"],
                    updated_at=row["updated_at"],
                )
                for row in rows
            }

    def get_watermark(self, hunt_id: str) -> HuntExecutionWatermark | None:
        with self._connect() as conn:
            conn.row_factory = sqlite3.Row
            cursor = conn.execute(
                "SELECT * FROM hunt_execution_watermarks WHERE hunt_id = ?",
                (hunt_id.upper(),),
            )
            row = cursor.fetchone()
            if not row:
                return None
            return HuntExecutionWatermark(
                hunt_id=row["hunt_id"],
                target_siem=row["target_siem"],
                query_file=row["query_file"],
                last_executed_at=row["last_executed_at"],
                last_window_start=row["last_window_start"],
                last_window_end=row["last_window_end"],
                run_count=row["run_count"],
                last_outcome=row["last_outcome"],
                last_matched_count=row["last_matched_count"],
                updated_at=row["updated_at"],
            )

    def update_watermark(
        self,
        hunt_id: str,
        target_siem: str,
        query_file: str,
        last_window_start: str,
        last_window_end: str,
        outcome: str,
        matched_count: int,
    ) -> HuntExecutionWatermark:
        now_iso = datetime.now(UTC).isoformat()
        clean_hunt_id = hunt_id.upper()

        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO hunt_execution_watermarks (
                    hunt_id, target_siem, query_file, last_executed_at,
                    last_window_start, last_window_end, run_count,
                    last_outcome, last_matched_count, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(hunt_id) DO UPDATE SET
                    target_siem = excluded.target_siem,
                    query_file = excluded.query_file,
                    last_executed_at = excluded.last_executed_at,
                    last_window_start = excluded.last_window_start,
                    last_window_end = excluded.last_window_end,
                    run_count = hunt_execution_watermarks.run_count + 1,
                    last_outcome = excluded.last_outcome,
                    last_matched_count = excluded.last_matched_count,
                    updated_at = excluded.updated_at
                """,
                (
                    clean_hunt_id,
                    target_siem,
                    query_file,
                    now_iso,
                    last_window_start,
                    last_window_end,
                    1,
                    outcome,
                    matched_count,
                    now_iso,
                ),
            )
            run_count = conn.execute(
                "SELECT run_count FROM hunt_execution_watermarks WHERE hunt_id = ?",
                (clean_hunt_id,),
            ).fetchone()[0]

        return HuntExecutionWatermark(
            hunt_id=clean_hunt_id,
            target_siem=target_siem,
            query_file=query_file,
            last_executed_at=now_iso,
            last_window_start=last_window_start,
            last_window_end=last_window_end,
            run_count=run_count,
            last_outcome=outcome,
            last_matched_count=matched_count,
            updated_at=now_iso,
        )

    def list_watermarks(self) -> list[HuntExecutionWatermark]:
        with self._connect() as conn:
            conn.row_factory = sqlite3.Row
            cursor = conn.execute(
                "SELECT * FROM hunt_execution_watermarks ORDER BY last_executed_at DESC"
            )
            return [
                HuntExecutionWatermark(
                    hunt_id=row["hunt_id"],
                    target_siem=row["target_siem"],
                    query_file=row["query_file"],
                    last_executed_at=row["last_executed_at"],
                    last_window_start=row["last_window_start"],
                    last_window_end=row["last_window_end"],
                    run_count=row["run_count"],
                    last_outcome=row["last_outcome"],
                    last_matched_count=row["last_matched_count"],
                    updated_at=row["updated_at"],
                )
                for row in cursor.fetchall()
            ]

    def stage_sweep(
        self,
        hunt_id: str,
        target_siem: str,
        query_file: str,
        query_text: str,
        time_range_days: int = 1,
        justification: str = "",
        composite_queries: list[dict[str, Any]] | None = None,
    ) -> StagedSweep:
        sweep, _created = self.stage_sweep_once(
            hunt_id,
            target_siem,
            query_file,
            query_text,
            time_range_days,
            justification,
            composite_queries,
        )
        return sweep

    def stage_sweep_once(
        self,
        hunt_id: str,
        target_siem: str,
        query_file: str,
        query_text: str,
        time_range_days: int = 1,
        justification: str = "",
        composite_queries: list[dict[str, Any]] | None = None,
    ) -> tuple[StagedSweep, bool]:
        """Create one active sweep per hunt/target; return whether this call created it."""
        clean_hunt_id = hunt_id.upper()
        sweep_id = f"SWEEP-{clean_hunt_id}-{uuid.uuid4().hex[:6]}"
        now_iso = datetime.now(UTC).isoformat()
        comp_queries = composite_queries or []

        sweep = StagedSweep(
            sweep_id=sweep_id,
            hunt_id=clean_hunt_id,
            target_siem=target_siem,
            query_file=query_file,
            query_text=query_text,
            time_range_days=time_range_days,
            justification=justification or f"Automated scheduled sweep for {clean_hunt_id}",
            staged_at=now_iso,
            status="pending_approval",
            composite_queries=comp_queries,
        )

        with self._connect() as conn:
            # Reserve the write transaction before checking, so separate
            # scheduler processes cannot both create an active row.
            conn.execute("BEGIN IMMEDIATE")
            conn.row_factory = sqlite3.Row
            existing = conn.execute(
                """
                SELECT * FROM hunt_staged_sweeps
                WHERE hunt_id = ? AND target_siem = ?
                  AND status IN ('pending_approval', 'approved', 'running', 'failed')
                ORDER BY staged_at DESC LIMIT 1
                """,
                (clean_hunt_id, target_siem),
            ).fetchone()
            if existing:
                return self._row_to_staged_sweep(existing), False
            try:
                conn.execute(
                    """
                    INSERT INTO hunt_staged_sweeps (
                        sweep_id, hunt_id, target_siem, query_file, query_text,
                        time_range_days, justification, staged_at, status, composite_queries_json
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        sweep.sweep_id,
                        sweep.hunt_id,
                        sweep.target_siem,
                        sweep.query_file,
                        sweep.query_text,
                        sweep.time_range_days,
                        sweep.justification,
                        sweep.staged_at,
                        sweep.status,
                        json.dumps(comp_queries),
                    ),
                )
            except sqlite3.IntegrityError:
                existing = conn.execute(
                    """
                    SELECT * FROM hunt_staged_sweeps
                    WHERE hunt_id = ? AND target_siem = ?
                      AND status IN ('pending_approval', 'approved', 'running', 'failed')
                    ORDER BY staged_at DESC LIMIT 1
                    """,
                    (clean_hunt_id, target_siem),
                ).fetchone()
                if existing:
                    return self._row_to_staged_sweep(existing), False
                raise
        return sweep, True

    def claim_sweep_execution(self, sweep_id: str, actor: str) -> StagedSweep | None:
        """Atomically claim a pending/approved sweep. Only one caller can win."""
        now_iso = datetime.now(UTC).isoformat()
        with self._connect() as conn:
            conn.execute(
                """
                UPDATE hunt_staged_sweeps SET
                    status = 'running', approved_by = ?, approved_at = ?
                WHERE sweep_id = ? AND status IN ('pending_approval', 'approved')
                """,
                (actor, now_iso, sweep_id),
            )
            if conn.execute("SELECT changes()").fetchone()[0] != 1:
                return None
            conn.row_factory = sqlite3.Row
            row = conn.execute(
                "SELECT * FROM hunt_staged_sweeps WHERE sweep_id = ?", (sweep_id,)
            ).fetchone()
            return self._row_to_staged_sweep(row) if row else None

    def expire_stale_pending_sweeps(self, max_age_days: int = 30) -> int:
        """Expire abandoned approval requests so they no longer block fresh staging."""
        cutoff = datetime.now(UTC).timestamp() - max_age_days * 86400
        cutoff_iso = datetime.fromtimestamp(cutoff, UTC).isoformat()
        with self._connect() as conn:
            cursor = conn.execute(
                """
                UPDATE hunt_staged_sweeps SET status = 'expired'
                WHERE status = 'pending_approval' AND staged_at < ?
                """,
                (cutoff_iso,),
            )
            return cursor.rowcount

    def _row_to_staged_sweep(self, row: sqlite3.Row) -> StagedSweep:
        comp_queries: list[dict[str, Any]] = []
        if (
            "composite_queries_json" in row.keys()  # noqa: SIM118 (sqlite3.Row checks values with 'in')
            and row["composite_queries_json"]
        ):
            with contextlib.suppress(Exception):
                comp_queries = json.loads(row["composite_queries_json"])
        return StagedSweep(
            sweep_id=row["sweep_id"],
            hunt_id=row["hunt_id"],
            target_siem=row["target_siem"],
            query_file=row["query_file"],
            query_text=row["query_text"],
            time_range_days=row["time_range_days"],
            justification=row["justification"],
            staged_at=row["staged_at"],
            status=row["status"],
            approved_by=row["approved_by"],
            approved_at=row["approved_at"],
            rejection_reason=row["rejection_reason"],
            execution_outcome=row["execution_outcome"],
            matched_count=row["matched_count"],
            composite_queries=comp_queries,
        )

    def get_staged_sweep(self, sweep_id_or_hunt_id: str) -> StagedSweep | None:
        key = sweep_id_or_hunt_id.strip()
        with self._connect() as conn:
            conn.row_factory = sqlite3.Row
            if key.startswith("SWEEP-"):
                cursor = conn.execute(
                    "SELECT * FROM hunt_staged_sweeps WHERE sweep_id = ?",
                    (key,),
                )
            else:
                # Find most recent pending staged sweep for this hunt
                cursor = conn.execute(
                    """
                    SELECT * FROM hunt_staged_sweeps
                    WHERE hunt_id = ?
                    ORDER BY CASE WHEN status = 'pending_approval' THEN 0 ELSE 1 END, staged_at DESC
                    LIMIT 1
                    """,
                    (key.upper(),),
                )
            row = cursor.fetchone()
            if not row:
                return None
            return self._row_to_staged_sweep(row)

    def list_staged_sweeps(self, status: str | None = "pending_approval") -> list[StagedSweep]:
        with self._connect() as conn:
            conn.row_factory = sqlite3.Row
            if status:
                cursor = conn.execute(
                    "SELECT * FROM hunt_staged_sweeps WHERE status = ? ORDER BY staged_at DESC",
                    (status,),
                )
            else:
                cursor = conn.execute("SELECT * FROM hunt_staged_sweeps ORDER BY staged_at DESC")
            return [self._row_to_staged_sweep(row) for row in cursor.fetchall()]

    def mark_sweep_status(
        self,
        sweep_id: str,
        status: str,
        *,
        actor: str = "analyst",
        reason: str = "",
        outcome: str = "",
        matched_count: int = 0,
    ) -> None:
        now_iso = datetime.now(UTC).isoformat()
        with self._connect() as conn:
            if status in ("approved", "executed"):
                conn.execute(
                    """
                    UPDATE hunt_staged_sweeps SET
                        status = ?,
                        approved_by = ?,
                        approved_at = ?,
                        execution_outcome = ?,
                        matched_count = ?
                    WHERE sweep_id = ?
                    """,
                    (status, actor, now_iso, outcome, matched_count, sweep_id),
                )
            elif status == "rejected":
                conn.execute(
                    """
                    UPDATE hunt_staged_sweeps SET
                        status = ?,
                        rejection_reason = ?
                    WHERE sweep_id = ?
                    """,
                    (status, reason, sweep_id),
                )
            else:
                conn.execute(
                    "UPDATE hunt_staged_sweeps SET status = ? WHERE sweep_id = ?",
                    (status, sweep_id),
                )

    def record_finding(self, report: Any) -> str:
        """Persist a triaged hunt finding into the SQLite findings ledger."""
        finding_id = f"FINDING-{report.hunt_id.upper()}-{uuid.uuid4().hex[:6]}"
        now_iso = getattr(report, "triaged_at", "") or datetime.now(UTC).isoformat()
        entities_json = json.dumps(getattr(report, "extracted_entities", {}))
        techniques_json = json.dumps(getattr(report, "technique_matches", []))

        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO hunt_execution_findings (
                    finding_id, hunt_id, sweep_id, target_siem, verdict,
                    confidence, summary, rationale, entities_json,
                    technique_matches_json, recommended_action,
                    event_count, triaged_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    finding_id,
                    report.hunt_id.upper(),
                    report.sweep_id,
                    report.target_siem,
                    report.verdict,
                    report.confidence,
                    report.summary,
                    report.rationale,
                    entities_json,
                    techniques_json,
                    report.recommended_action,
                    report.event_count,
                    now_iso,
                ),
            )
        return finding_id

    def update_finding_pivots(self, finding_id: str, pivots: list[dict[str, Any]]) -> None:
        """Attach automated investigation pivot results to a finding."""
        with self._connect() as conn:
            conn.execute(
                "UPDATE hunt_execution_findings SET pivots_json = ? WHERE finding_id = ?",
                (json.dumps(pivots), finding_id.strip()),
            )

    def update_finding_tuning(
        self,
        finding_id: str,
        status: str,
        instruction: str = "",
        summary: str = "",
    ) -> None:
        """Update rule tuning state on a finding."""
        with self._connect() as conn:
            conn.execute(
                """
                UPDATE hunt_execution_findings
                SET tuning_status = ?, tuning_instruction = ?, tuning_summary = ?
                WHERE finding_id = ?
                """,
                (status, instruction, summary, finding_id.strip()),
            )

    def list_findings(
        self,
        hunt_id: str | None = None,
        *,
        limit: int = 100,
        offset: int = 0,
    ) -> list[dict[str, Any]]:
        """List a bounded page of newest findings from the ledger."""
        if limit < 1:
            raise ValueError("limit must be greater than zero")
        if offset < 0:
            raise ValueError("offset must not be negative")
        with self._connect() as conn:
            conn.row_factory = sqlite3.Row
            if hunt_id:
                cursor = conn.execute(
                    """SELECT * FROM hunt_execution_findings WHERE hunt_id = ?
                    ORDER BY triaged_at DESC LIMIT ? OFFSET ?""",
                    (hunt_id.upper(), limit, offset),
                )
            else:
                cursor = conn.execute(
                    "SELECT * FROM hunt_execution_findings "
                    "ORDER BY triaged_at DESC LIMIT ? OFFSET ?",
                    (limit, offset),
                )
            findings = []
            for row in cursor:
                d = dict(row)
                pivots_raw = d.get("pivots_json", "[]")
                try:
                    pivots = json.loads(pivots_raw) if pivots_raw else []
                except (json.JSONDecodeError, TypeError):
                    pivots = []

                findings.append(
                    {
                        "finding_id": d["finding_id"],
                        "hunt_id": d["hunt_id"],
                        "sweep_id": d["sweep_id"],
                        "target_siem": d["target_siem"],
                        "verdict": d["verdict"],
                        "confidence": d["confidence"],
                        "summary": d["summary"],
                        "rationale": d["rationale"],
                        "extracted_entities": json.loads(d["entities_json"]),
                        "technique_matches": json.loads(d["technique_matches_json"]),
                        "recommended_action": d["recommended_action"],
                        "event_count": d["event_count"],
                        "triaged_at": d["triaged_at"],
                        "pivots": pivots,
                        "tuning_status": d.get("tuning_status", "none"),
                        "tuning_instruction": d.get("tuning_instruction", ""),
                        "tuning_summary": d.get("tuning_summary", ""),
                    }
                )
            return findings

    def get_finding(self, finding_id: str) -> dict[str, Any] | None:
        """Retrieve a single finding by ID."""
        with self._connect() as conn:
            conn.row_factory = sqlite3.Row
            cursor = conn.execute(
                "SELECT * FROM hunt_execution_findings WHERE finding_id = ?",
                (finding_id.strip(),),
            )
            row = cursor.fetchone()
            if not row:
                return None

            d = dict(row)
            pivots_raw = d.get("pivots_json", "[]")
            try:
                pivots = json.loads(pivots_raw) if pivots_raw else []
            except (json.JSONDecodeError, TypeError):
                pivots = []

            return {
                "finding_id": d["finding_id"],
                "hunt_id": d["hunt_id"],
                "sweep_id": d["sweep_id"],
                "target_siem": d["target_siem"],
                "verdict": d["verdict"],
                "confidence": d["confidence"],
                "summary": d["summary"],
                "rationale": d["rationale"],
                "extracted_entities": json.loads(d["entities_json"]),
                "technique_matches": json.loads(d["technique_matches_json"]),
                "recommended_action": d["recommended_action"],
                "event_count": d["event_count"],
                "triaged_at": d["triaged_at"],
                "pivots": pivots,
                "tuning_status": d.get("tuning_status", "none"),
                "tuning_instruction": d.get("tuning_instruction", ""),
                "tuning_summary": d.get("tuning_summary", ""),
            }
