"""Fail-closed gates for live SIEM/EDR query deployment.

Dry-run / simulated deploy stays allowed so operators can preview. Live pushes
require a hunt record that is not publish-blocked, not activation-gated/parked,
and not still ``readiness: unvalidated``.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from hecate_runner.lifecycle import find_hunt_path, parse_hunt_frontmatter
from hecate_runner.workspace_paths import normalize_hunt_id, read_artifact


class DeployBlockedError(ValueError):
    """Live deploy refused because the hunt is not deploy-safe."""

    def __init__(self, hunt_id: str, reasons: list[str]) -> None:
        self.hunt_id = hunt_id
        self.reasons = list(reasons)
        joined = "; ".join(self.reasons) if self.reasons else "deploy safety check failed"
        super().__init__(f"Live deploy blocked for {hunt_id}: {joined}")


_BLOCKING_TAGS = frozenset({"parked", "activation-gate", "activation_gate"})


def _tag_set(frontmatter: dict[str, Any]) -> set[str]:
    raw = frontmatter.get("tags") or []
    if isinstance(raw, str):
        raw = [raw]
    if not isinstance(raw, list):
        return set()
    return {str(tag).strip().lower() for tag in raw if str(tag).strip()}


def live_deploy_blockers(workspace: Path, hunt_id: str) -> list[str]:
    """Return human-readable reasons a live deploy must not proceed (empty = ok)."""
    try:
        norm_id = normalize_hunt_id(hunt_id)
    except ValueError:
        return [f"invalid hunt id {hunt_id!r}"]

    hunt_path = find_hunt_path(Path(workspace), norm_id)
    if hunt_path is None:
        return [
            "hunt markdown not found; cannot verify publish_check/readiness before a live push"
        ]

    try:
        content = read_artifact(hunt_path, Path(workspace))
    except OSError as exc:
        return [f"could not read hunt file ({exc})"]

    fm, _, _ = parse_hunt_frontmatter(content)
    reasons: list[str] = []

    publish_check = str(fm.get("publish_check") or "").strip().lower()
    if publish_check == "block":
        reasons.append("publish_check=block")

    tags = _tag_set(fm)
    blocked_tags = sorted(tags & _BLOCKING_TAGS)
    if blocked_tags:
        reasons.append("tags include " + ", ".join(blocked_tags))

    readiness = str(fm.get("readiness") or "").strip().lower()
    if readiness == "unvalidated":
        reasons.append("readiness=unvalidated")

    status = str(fm.get("status") or "").strip().lower()
    if status in {"planning", "suppressed", "retired", "deprecated"}:
        reasons.append(f"status={status}")

    return reasons


def assert_live_deploy_allowed(workspace: Path, hunt_id: str) -> None:
    """Raise ``DeployBlockedError`` when a live SIEM/EDR push must not proceed."""
    reasons = live_deploy_blockers(workspace, hunt_id)
    if reasons:
        raise DeployBlockedError(hunt_id, reasons)
