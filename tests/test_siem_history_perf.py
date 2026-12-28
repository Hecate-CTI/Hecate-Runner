"""Tests for batched drift_events inserts, covering index, and history pruning."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path

from hecate_runner.siem_history import (
    get_tracked_query_statuses,
    init_drift_db,
    prune_drift_history,
    record_audit_sweep,
    record_query_version,
)


def test_record_audit_sweep_batches_and_prunes_old_rows(tmp_path: Path) -> None:
    old_ts = (datetime.now(UTC) - timedelta(days=120)).isoformat()
    fresh_ts = datetime.now(UTC).isoformat()

    record_audit_sweep(
        tmp_path,
        {
            "audited_at": old_ts,
            "total_hunts": 1,
            "total_queries": 3,
            "drifted_count": 1,
            "missing_count": 1,
            "drifted_by_hunt": {"H-1": [{"target": "elastic_eql", "file": "a.eql"}]},
            "missing_by_hunt": {"H-2": [{"target": "elastic_eql", "file": "b.eql"}]},
            "pending_decommission_by_hunt": {"H-3": [{"target": "elastic_eql", "file": "c.eql"}]},
        },
        trigger="maintenance",
    )
    record_audit_sweep(
        tmp_path,
        {
            "audited_at": fresh_ts,
            "total_hunts": 1,
            "total_queries": 1,
            "in_sync_count": 1,
        },
        trigger="maintenance",
    )
    record_query_version(tmp_path, "H-1", "elastic_eql", "a.eql", "process where true", "r-1")
    assert get_tracked_query_statuses(tmp_path) == {("H-1", "elastic_eql", "a.eql"): "active"}

    conn = init_drift_db(tmp_path)
    try:
        indexes = {row[1] for row in conn.execute("PRAGMA index_list('query_versions')").fetchall()}
        assert "idx_query_versions_covering" in indexes
        assert conn.execute("SELECT COUNT(*) FROM drift_events").fetchone()[0] == 3
        assert conn.execute("SELECT COUNT(*) FROM audit_sweeps").fetchone()[0] == 2
    finally:
        conn.close()

    deleted = prune_drift_history(tmp_path, retention_days=90)
    assert deleted == 4  # 3 old drift_events + 1 old audit_sweep

    conn = init_drift_db(tmp_path)
    try:
        assert conn.execute("SELECT COUNT(*) FROM drift_events").fetchone()[0] == 0
        assert conn.execute("SELECT COUNT(*) FROM audit_sweeps").fetchone()[0] == 1
    finally:
        conn.close()
