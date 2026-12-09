"""Bind an analyst's source-claim review to the exact hunt contents."""

from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from hecate_runner.lifecycle import find_hunt_path, parse_hunt_frontmatter
from hecate_runner.work_locks import exclusive_file_lock, lock_path_for
from hecate_runner.workspace_paths import read_artifact, write_artifact

_REVIEW_FIELDS = {
    "source_claims_reviewed",
    "source_claims_review_digest",
    "source_claims_reviewed_by",
    "source_claims_reviewed_at",
}


def source_review_digest(content: str) -> str:
    """Hash frontmatter and body, excluding only the review attestation itself."""
    metadata, raw, body = parse_hunt_frontmatter(content)
    if not raw or not metadata:
        raise ValueError("Valid hunt frontmatter is required")
    relevant = {str(k): v for k, v in metadata.items() if k not in _REVIEW_FIELDS}
    encoded = json.dumps(
        {"frontmatter": relevant, "body": body}, sort_keys=True, default=str
    ).encode()
    return hashlib.sha256(encoded).hexdigest()


def source_review_blocker(content: str, metadata: dict[str, Any]) -> str | None:
    """Legacy hunts remain unchanged; new drafts require a matching review."""
    if "source_claims_reviewed" not in metadata:
        return None
    if metadata.get("source_claims_reviewed") is not True:
        return "source claims have not been reviewed against their sources"
    try:
        if metadata.get("source_claims_review_digest") != source_review_digest(content):
            return "source claim review is missing or stale; re-review the current hunt"
    except ValueError:
        return "source claim review cannot be verified"
    return None


def inspect_source_review(workspace: Path, hunt_id: str) -> str:
    path = find_hunt_path(workspace, hunt_id)
    if not path:
        raise ValueError("Hunt not found")
    return source_review_digest(read_artifact(path, workspace))


def approve_source_review(workspace: Path, hunt_id: str, *, digest: str, reviewer: str) -> str:
    """Record an explicit analyst attestation only for the exact inspected hunt."""
    from hecate_runner.slack_bot import _update_frontmatter

    if not reviewer.strip():
        raise ValueError("Reviewer is required")
    path = find_hunt_path(workspace, hunt_id)
    if not path:
        raise ValueError("Hunt not found")
    with exclusive_file_lock(lock_path_for(path)):
        content = read_artifact(path, workspace)
        current = source_review_digest(content)
        if not digest or digest != current:
            raise ValueError("Hunt changed or digest did not match; inspect it again")
        updated = _update_frontmatter(
            content,
            {
                "source_claims_reviewed": "true",
                "source_claims_review_digest": json.dumps(current),
                "source_claims_reviewed_by": json.dumps(reviewer.strip()),
                "source_claims_reviewed_at": json.dumps(datetime.now(UTC).isoformat()),
            },
        )
        if updated is None:
            raise ValueError("Valid hunt frontmatter is required")
        write_artifact(path, updated, workspace)
    return current
