"""Slack Socket Mode bot service and interactive Action Handlers for Hecate.

Enables bidirectional human-in-the-loop (HITL) SecOps operations:
- Approve & Promote planning drafts to active status
- Deploy hunt queries to target SIEM and EDR platforms
- Replay purple-team emulation in the local sandbox
- Park or suppress non-actionable intelligence items
"""

from __future__ import annotations

import json
import logging
import re
import threading
import time
from collections import OrderedDict
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from hecate_runner.config import Settings
from hecate_runner.deploy_safety import DeployBlockedError
from hecate_runner.siem_targets import (
    QUERY_TARGET_BY_SUFFIX,
    should_filter_wildcard_targets,
    target_has_credentials,
)
from hecate_runner.slack_auth import SlackAction, SlackAuthorizer
from hecate_runner.slack_blocks import (
    build_approve_hunt_modal,
    build_pending_hunts_card,
    build_reject_hunt_modal,
    build_runner_status_card,
    build_slash_help_card,
    format_release_diff_message,
)
from hecate_runner.workspace_paths import (
    is_valid_hunt_id,
    query_directory,
    read_artifact,
    workspace_path,
    write_artifact,
)

log = logging.getLogger(__name__)


def extract_tuning_instruction(text: str) -> str | None:
    """Extract an explicit Sigma rule tuning instruction from Slack text.

    Returns None if the message is conversational chatter or does not contain
    an explicit tuning directive.
    """
    if not text:
        return None

    # Strip leading bot mentions e.g. <@U123456>, @hecate
    cleaned = re.sub(
        r"^(?:<@[A-Z0-9]+>\s*|@hecate\s*[:,]?\s*)", "", text.strip(), flags=re.IGNORECASE
    ).strip()

    if not cleaned:
        return None

    # Check for explicit "tune:" or "tune" prefix first
    lower = cleaned.lower()
    if lower.startswith("tune:"):
        rem = cleaned[5:].strip()
        rem = re.sub(
            r"^(?:(?:for|in)\s+)?(?:hunt\s+)?(?:H|HNT)-[A-Z0-9_-]+\s*[:,]?\s*(?:please\s*)?",
            "",
            rem,
            flags=re.IGNORECASE,
        ).strip()
        return rem if rem else None

    if lower.startswith("tune "):
        rem = cleaned[5:].strip()
        rem = re.sub(
            r"^(?:(?:for|in)\s+)?(?:hunt\s+)?(?:H|HNT)-[A-Z0-9_-]+\s*[:,]?\s*(?:please\s*)?",
            "",
            rem,
            flags=re.IGNORECASE,
        ).strip()
        return rem if rem else None

    # Strip optional leading hunt target clause or polite filler, e.g.
    # "for H-0702, please ", "in H-0702: ", "for hunt H-0702: ", "H-0702: ", "please "
    cleaned = re.sub(
        r"^(?:(?:for|in)\s+)?(?:hunt\s+)?(?:H|HNT)-[A-Z0-9_-]+\s*[:,]?\s*(?:please\s*)?|^please\s+",
        "",
        cleaned,
        flags=re.IGNORECASE,
    ).strip()

    if not cleaned:
        return None

    lower = cleaned.lower()
    if lower.startswith("tune:"):
        rem = cleaned[5:].strip()
        return rem if rem else None
    if lower.startswith("tune "):
        rem = cleaned[5:].strip()
        return rem if rem else None

    # Direct tuning verbs / keywords
    verbs = (
        "exclude:",
        "exclude ",
        "filter:",
        "filter ",
        "suppress:",
        "suppress ",
        "whitelist:",
        "whitelist ",
        "allowlist:",
        "allowlist ",
        "add:",
        "add ",
    )
    for v in verbs:
        if lower.startswith(v):
            return cleaned

    return None


def _load_workspace_dotenv(workspace: Path) -> None:
    try:
        from dotenv import load_dotenv

        load_dotenv(override=False)
        load_dotenv(workspace / ".env", override=False)
    except ImportError:
        pass


def _iter_hunt_query_files(
    workspace: Path,
    hunt_id: str,
    *,
    dry_run: bool,
    target: str | None,
    role: str,
) -> list[tuple[Path, str, str, str]]:
    """Resolve safe query files for ``hunt_id``, skipping unconfigured live wildcard targets."""
    _load_workspace_dotenv(workspace)
    query_dir = query_directory(Path(workspace), hunt_id)

    if not query_dir.exists() or query_dir.is_symlink() or not query_dir.is_dir():
        log.warning("Query directory not found or unsafe for %s at %s", hunt_id, query_dir)
        return []

    expected_root = workspace_path(Path(workspace), "queries").resolve()
    if not query_dir.resolve().is_relative_to(expected_root):
        raise ValueError(f"Query directory escapes queries root: {query_dir}")

    entries: list[tuple[Path, str, str, str]] = []
    filter_configured = not dry_run and target is None and should_filter_wildcard_targets(role=role)
    for q_file in sorted(query_dir.iterdir()):
        if q_file.is_symlink():
            raise ValueError(f"Refusing symlinked query file: {q_file}")
        if not q_file.is_file():
            continue
        tgt = QUERY_TARGET_BY_SUFFIX.get(q_file.suffix.lower())
        if not tgt:
            continue
        if target and target.lower() != tgt.lower():
            continue
        if filter_configured and not target_has_credentials(tgt, role=role):
            continue

        q_text = read_artifact(q_file, workspace).strip()
        title = q_file.stem.replace("__", " - ").replace("_", " ").title()
        entries.append((q_file, tgt, title, q_text))

    return entries


def deploy_queries_for_hunt(
    workspace: Path,
    hunt_id: str,
    dry_run: bool = True,
    target: str | None = None,
) -> list[dict[str, Any]]:
    """Deploy or simulate deployment of hunt queries to target SIEM/EDR platforms."""
    if not dry_run:
        from hecate_runner.deploy_safety import assert_live_deploy_allowed

        assert_live_deploy_allowed(Path(workspace), hunt_id)

    entries = _iter_hunt_query_files(
        workspace, hunt_id, dry_run=dry_run, target=target, role="write"
    )
    if not entries:
        return []

    from hecate_agent.api import deploy_transpiled_query, get_query_deployer

    from hecate_runner.work_locks import siem_mutate_lock

    results: list[dict[str, Any]] = []
    with siem_mutate_lock(Path(workspace), dry_run=dry_run), get_query_deployer() as deployer:
        for q_file, tgt, title, q_text in entries:
            res = deploy_transpiled_query(
                target=tgt,
                query=q_text,
                hunt_id=hunt_id,
                title=title,
                dry_run=dry_run,
                deployer=deployer,
            )
            results.append(
                {
                    "file": q_file.name,
                    "target": tgt,
                    "status": res.get("status"),
                    "ok": res.get("ok", False),
                    "remote_id": res.get("remote_id"),
                    "detail": res.get("detail", ""),
                    "request_summary": res.get("request_summary", {}),
                }
            )

    return results


def undeploy_queries_for_hunt(
    workspace: Path,
    hunt_id: str,
    dry_run: bool = True,
    target: str | None = None,
) -> list[dict[str, Any]]:
    """Undeploy or simulate teardown of hunt queries from target SIEM/EDR platforms."""
    entries = _iter_hunt_query_files(
        workspace, hunt_id, dry_run=dry_run, target=target, role="write"
    )
    if not entries:
        return []

    from hecate_agent.api import get_query_deployer, undeploy_transpiled_query

    from hecate_runner.work_locks import siem_mutate_lock

    results: list[dict[str, Any]] = []
    with siem_mutate_lock(Path(workspace), dry_run=dry_run):
        with get_query_deployer() as deployer:
            for q_file, tgt, title, q_text in entries:
                res = undeploy_transpiled_query(
                    target=tgt,
                    hunt_id=hunt_id,
                    title=title,
                    query=q_text,
                    dry_run=dry_run,
                    deployer=deployer,
                )
                results.append(
                    {
                        "file": q_file.name,
                        "target": tgt,
                        "status": res.get("status"),
                        "ok": res.get("ok", False),
                        "remote_id": res.get("remote_id"),
                        "detail": res.get("detail", ""),
                        "request_summary": res.get("request_summary", {}),
                    }
                )

        # Live undeploy does not touch local query files; drop the hunt's watermark so
        # audit-siem cannot reuse a stale in_sync cache for remotes that are now gone.
        if not dry_run and any(r.get("ok") for r in results):
            try:
                from hecate_runner.siem_drift import invalidate_hunt_drift_watermark

                invalidate_hunt_drift_watermark(workspace, hunt_id)
            except Exception as exc:
                log.warning("Could not invalidate drift watermark for %s: %s", hunt_id, exc)

    return results


def sync_queries_for_hunt(
    workspace: Path,
    hunt_id: str,
    dry_run: bool = True,
    target: str | None = None,
) -> list[dict[str, Any]]:
    """Verify synchronization and detect drift for hunt queries against target SIEM/EDR."""
    entries = _iter_hunt_query_files(
        workspace, hunt_id, dry_run=dry_run, target=target, role="read"
    )
    if not entries:
        return []

    from hecate_agent.api import get_query_deployer, sync_transpiled_query

    results: list[dict[str, Any]] = []
    with get_query_deployer() as deployer:
        for q_file, tgt, title, q_text in entries:
            res = sync_transpiled_query(
                target=tgt,
                query=q_text,
                hunt_id=hunt_id,
                title=title,
                dry_run=dry_run,
                deployer=deployer,
            )
            results.append(
                {
                    "file": q_file.name,
                    "target": tgt,
                    "status": res.get("status"),
                    "ok": res.get("ok", False),
                    "remote_id": res.get("remote_id"),
                    "detail": res.get("detail", ""),
                    "local_query": res.get("local_query", ""),
                    "remote_query": res.get("remote_query"),
                    "drift_diff": res.get("drift_diff"),
                    "request_summary": res.get("request_summary", {}),
                }
            )

    return results


def promote_hunt(workspace: Path, hunt_id: str) -> dict[str, Any]:
    """Promote a planning hunt to active status in the workspace."""
    if not is_valid_hunt_id(hunt_id):
        return {"ok": False, "hunt_id": hunt_id, "error": f"Invalid hunt ID: {hunt_id}"}

    from hecate_runner.lifecycle import find_hunt_path

    hunt_path = find_hunt_path(workspace, hunt_id)
    if not hunt_path:
        return {"ok": False, "hunt_id": hunt_id, "error": f"Hunt file not found for {hunt_id}"}

    content = read_artifact(hunt_path, workspace)

    if re.search(r"^status:\s*(active|promoted|completed)\s*$", content, re.MULTILINE):
        return {
            "ok": True,
            "hunt_id": hunt_id,
            "status": "active",
            "already_promoted": True,
            "path": str(hunt_path),
        }

    updated_content, count = re.subn(
        r"^status:\s*planning\s*$",
        "status: active",
        content,
        flags=re.MULTILINE,
    )
    if count == 0:
        updated_content, count = re.subn(
            r"^status:.*$",
            "status: active",
            content,
            flags=re.MULTILINE,
        )

    write_artifact(hunt_path, updated_content, workspace)
    log.info("Hunt %s promoted to active in %s", hunt_id, hunt_path)
    return {
        "ok": True,
        "hunt_id": hunt_id,
        "status": "active",
        "already_promoted": False,
        "path": str(hunt_path),
    }


def park_hunt(
    workspace: Path, hunt_id: str, reason: str = "Analyst suppressed via Slack"
) -> dict[str, Any]:
    """Mark a hunt bundle as suppressed / parked in the workspace."""
    if not is_valid_hunt_id(hunt_id):
        return {"ok": False, "hunt_id": hunt_id, "error": f"Invalid hunt ID: {hunt_id}"}

    from hecate_runner.lifecycle import find_hunt_path

    hunt_path = find_hunt_path(workspace, hunt_id)
    if not hunt_path:
        return {"ok": False, "hunt_id": hunt_id, "error": f"Hunt file not found for {hunt_id}"}

    content = read_artifact(hunt_path, workspace)

    updated_content = _update_frontmatter(content, {"status": "suppressed"})
    if updated_content is None:
        return {"ok": False, "hunt_id": hunt_id, "error": f"No frontmatter in {hunt_path}"}
    write_artifact(hunt_path, updated_content, workspace)
    log.info("Hunt %s suppressed in %s", hunt_id, hunt_path)
    return {
        "ok": True,
        "hunt_id": hunt_id,
        "status": "suppressed",
        "reason": reason,
        "path": str(hunt_path),
    }


def _update_frontmatter(content: str, values: dict[str, str]) -> str | None:
    """Set top-level frontmatter keys without touching the body.

    Hunt bodies embed Sigma rules with their own `status:` lines, so edits must
    stay between the opening and closing `---`. Returns None without frontmatter.
    """
    lines = content.split("\n")
    if not lines or lines[0].strip() != "---":
        return None
    end = next((i for i, line in enumerate(lines[1:], 1) if line.strip() == "---"), None)
    if end is None:
        return None

    remaining = dict(values)
    head = lines[1:end]
    for i, line in enumerate(head):
        key = line.split(":", 1)[0]
        if ":" in line and key in remaining:
            head[i] = f"{key}: {remaining.pop(key)}"
    head.extend(f"{key}: {value}" for key, value in remaining.items())
    return "\n".join([lines[0], *head, *lines[end:]])


#: Tags that describe an unreviewed draft and stop being true once a reviewer approves it.
_DRAFT_ONLY_TAGS = frozenset({"draft", "requires-human-review"})


def _finalize_approved_body(
    content: str, hunt_id: str, title: str, reviewer: str, reviewed_at: datetime
) -> str:
    """Remove the body's draft markers from an approved hunt.

    Strips draft branding only. Does **not** invent CHECK execution evidence or
    close KEEP — publish_check already blocks unfinished LOCK stubs unless the
    reviewer supplies an explicit override.
    """
    content = content.replace(
        f"# {hunt_id}: DRAFT - Automated Hunt Draft\n",
        f"# {hunt_id}: {title}\n",
        1,
    )
    content = re.sub(
        r">\s*\*\*⚠️\s*DRAFT\s*/[^*\n]*\*\*.*\n(?:>\s*.*\n)*\n*",
        "",
        content,
        count=1,
    )
    content = content.replace(
        "> **⚠️ This hunt was auto-generated by hecate-runner.**\n"
        "> **Do not execute queries until a human reviews the Learn/Observe sections "
        "and advances the status.**\n",
        "",
        1,
    )
    content = content.replace(
        "- **Hunter:** hecate-runner orchestrator (draft)\n",
        "- **Hunter:** hecate-runner orchestrator\n",
        1,
    )
    content = content.replace("- **Status:** planning\n", "- **Status:** active\n", 1)
    reviewed = f"**Reviewed:** {reviewed_at.strftime('%Y-%m-%d %H:%M:%S UTC')} by {reviewer}"
    content = content.replace(
        "**Next Review:** [Human review required before status can advance to `in-progress`]",
        reviewed,
        1,
    )
    content = re.sub(
        r"\*\*Next Review:\*\*\s*BLOCKED until CHECK is lab-validated and KEEP is closed[^\n]*",
        reviewed,
        content,
        count=1,
    )
    return content


def list_pending_hunts(workspace: Path) -> list[dict[str, Any]]:
    """Hunts whose frontmatter status is `planning`, oldest ID first."""
    from hecate_runner.lifecycle import parse_hunt_frontmatter

    pending = []
    for path in sorted(workspace_path(workspace, "hunts").glob("**/H-*.md")):
        try:
            fm, _, _ = parse_hunt_frontmatter(read_artifact(path, workspace))
        except (OSError, ValueError) as exc:
            log.warning("Could not read hunt %s: %s", path, exc)
            continue
        if str(fm.get("status") or "").strip().lower() != "planning":
            continue
        techniques = fm.get("techniques") or []
        pending.append(
            {
                "hunt_id": str(fm.get("hunt_id") or path.stem),
                "title": str(fm.get("title") or ""),
                "date": str(fm.get("date") or ""),
                "techniques": [str(t) for t in techniques] if isinstance(techniques, list) else [],
                "research_id": str(fm.get("spawned_from") or ""),
                "path": str(path),
                "publish_check": str(fm.get("publish_check") or ""),
                "publish_blocking": _blocking_count(fm.get("publish_findings")),
                "lab_probe": str(fm.get("lab_probe") or ""),
                "lab_probe_provider": _frontmatter_scalar(fm.get("lab_probe_provider")),
                "lab_probe_window_days": fm.get("lab_probe_window_days") or 0,
                "lab_probe_hits": fm.get("lab_probe_hits") or 0,
            }
        )
    return pending


def list_pending_release_digests(settings: Settings) -> list[dict[str, Any]]:
    """Latest ``awaiting_review`` promotion digest per hunt (hides superseded rows)."""
    if not settings.github_publishing_enabled:
        return []
    try:
        from hecate_runner.github_publisher import outbox_for

        return outbox_for(settings).latest_awaiting_review()
    except Exception as exc:
        log.warning("Could not list pending release digests: %s", exc)
        return []


def pending_review_attachments(settings: Settings, *, notice: str = "") -> list[dict[str, Any]]:
    """Combined planning + latest-release pending card for Slack."""
    return build_pending_hunts_card(
        list_pending_hunts(settings.hecate_workspace),
        notice=notice,
        releases=list_pending_release_digests(settings),
    )


def _frontmatter_scalar(raw: Any) -> str:
    """JSON-encoded frontmatter scalars decode to a plain string."""
    if raw is None:
        return ""
    if isinstance(raw, str):
        text = raw.strip()
        if text.startswith('"') or text.startswith("'"):
            try:
                parsed = json.loads(text)
            except json.JSONDecodeError:
                return text.strip("\"'")
            return str(parsed) if parsed is not None else ""
        return text
    return str(raw)


def _blocking_count(raw: Any) -> int:
    findings = raw if isinstance(raw, list) else []
    if isinstance(raw, str) and raw.strip():
        try:
            parsed = json.loads(raw)
        except json.JSONDecodeError:
            parsed = []
        findings = parsed if isinstance(parsed, list) else []
    return sum(1 for item in findings if isinstance(item, dict) and item.get("severity") == "block")


def review_hunt(
    workspace: Path,
    hunt_id: str,
    *,
    approve: bool,
    reviewer: str,
    reason: str = "",
    override: str = "",
) -> dict[str, Any]:
    """Approve (active) or reject (suppressed) a planning hunt and record the reviewer.

    Refuses hunts that are no longer `planning`, so a stale Slack button cannot
    reverse a decision someone else already made. Approval also refuses a hunt
    whose publish check has a blocking finding, unless the reviewer supplies an
    override that is stored with their name.
    """
    if not is_valid_hunt_id(hunt_id):
        return {"ok": False, "hunt_id": hunt_id, "error": f"Invalid hunt ID: {hunt_id}"}

    from hecate_runner.lifecycle import find_hunt_path, parse_hunt_frontmatter
    from hecate_runner.publish_check import evaluate_saved_hunt, findings_json

    hunt_path = find_hunt_path(workspace, hunt_id)
    if hunt_path is None:
        return {"ok": False, "hunt_id": hunt_id, "error": f"Hunt file not found for {hunt_id}"}

    content = read_artifact(hunt_path, workspace)
    fm, _, _ = parse_hunt_frontmatter(content)
    current = str(fm.get("status") or "").strip()
    if current.lower() != "planning":
        return {
            "ok": False,
            "hunt_id": hunt_id,
            "error": f"{hunt_id} is `{current or 'unknown'}`, not awaiting review",
        }

    report = evaluate_saved_hunt(workspace, hunt_id, content)
    blocking = report.blocking()
    override_text = override.strip()
    if approve and blocking and len(override_text) < 12:
        shown = "; ".join(item.message for item in blocking[:3])
        return {
            "ok": False,
            "hunt_id": hunt_id,
            "needs_override": True,
            "findings": [item.to_dict() for item in blocking],
            "error": f"{hunt_id} has {len(blocking)} blocking publish finding(s): {shown}",
        }

    status = "active" if approve else "suppressed"
    reviewed_at = datetime.now(UTC)
    values = {
        "status": status,
        "review_decision": "approved" if approve else "rejected",
        "reviewed_by": json.dumps(reviewer),
        "reviewed_at": json.dumps(reviewed_at.isoformat(timespec="seconds")),
        "review_reason": json.dumps(reason.strip()),
        "publish_check": report.verdict,
        "publish_findings": findings_json(report),
    }
    if approve and blocking:
        values["publish_override"] = json.dumps(override_text)
        values["publish_override_by"] = json.dumps(reviewer)
    title = str(fm.get("title") or "")
    if approve:
        title = title.removeprefix("DRAFT - ")
        values["title"] = json.dumps(title, ensure_ascii=False)
        values["hunter"] = str(fm.get("hunter") or "").removesuffix(" (draft)")
        tags = [t for t in fm.get("tags") or [] if t not in _DRAFT_ONLY_TAGS]
        values["tags"] = json.dumps(tags)
    updated = _update_frontmatter(content, values)
    if updated is not None and approve:
        updated = _finalize_approved_body(updated, hunt_id, title, reviewer, reviewed_at)
    if updated is None:
        return {"ok": False, "hunt_id": hunt_id, "error": f"No frontmatter in {hunt_path}"}
    write_artifact(hunt_path, updated, workspace)
    log.info("Hunt %s %s via Slack by %s", hunt_id, status, reviewer)
    return {"ok": True, "hunt_id": hunt_id, "status": status, "path": str(hunt_path)}


def publish_reviewed_hunt(
    settings: Settings, hunt_id: str, *, reviewer: str, rights_note: str
) -> dict[str, Any]:
    """Record the release sign-off for the hunt's current snapshot and open its PR.

    The sign-off is bound to the snapshot's digest, so it must be taken after
    the review decision is written into the hunt's frontmatter.
    """
    if not is_valid_hunt_id(hunt_id):
        return {"ok": False, "error": f"Invalid hunt ID: {hunt_id}"}

    from hecate_runner.github_publisher import _snapshot_bundle, enqueue_hunt, sync_outbox
    from hecate_runner.public_review import approve_public_review, prepare_public_review

    try:
        files, _ = _snapshot_bundle(settings, hunt_id)
        approve_public_review(
            settings,
            files,
            expected_digest=prepare_public_review(settings, files)["digest"],
            reviewer=reviewer,
            rights_note=rights_note,
            privacy_checked=True,
            redistribution_checked=True,
        )
        if enqueue_hunt(settings, hunt_id) == "awaiting_review":
            return {"ok": False, "error": "the release sign-off did not match the queued snapshot"}
        result = next(
            (r for r in sync_outbox(settings, max_items=1) if r.hunt_id == hunt_id),
            None,
        )
    except Exception as exc:
        log.warning("Publishing %s after review failed: %s", hunt_id, exc)
        return {"ok": False, "error": str(exc)}
    if result is None or not result.pr_url:
        return {"ok": False, "error": "queued, but the publisher has not opened a pull request yet"}
    return {"ok": True, "pr_url": result.pr_url, "pr_number": result.pr_number}


def replay_hunt_purple_team(workspace: Path | str, hunt_id: str) -> dict[str, Any]:
    """Evaluate independent cases; rule-derived sanity never counts as recall."""
    from hecate_runner.continuous_replay import evaluate_hunt_replay

    if not is_valid_hunt_id(hunt_id):
        return {"ok": False, "hunt_id": hunt_id, "error": f"Invalid hunt ID: {hunt_id}"}
    try:
        return evaluate_hunt_replay(Path(workspace), hunt_id)
    except ValueError as exc:
        return {"ok": False, "hunt_id": hunt_id, "error": str(exc)}


def execute_adhoc_hunt(
    settings: Settings,
    topic: str,
    content: str | None = None,
    dry_run: bool = False,
) -> Any:
    """Trigger an immediate ad-hoc hunt cycle for a given topic or CVE."""
    from datetime import UTC, datetime

    from hecate_runner.cti.base import CTIItem
    from hecate_runner.orchestrator import build_orchestrator_for_item

    item_content = (
        content
        or f"Ad-hoc threat intelligence hunt request for {topic}. Analyze recent exploitation, threat actor tradecraft, TTPs, and detection opportunities."
    )
    item = CTIItem(
        content=item_content,
        source="slack_command",
        received_at=datetime.now(UTC),
        identifier=f"slack_{topic.replace(' ', '_')}",
        title=topic,
    )
    orch = build_orchestrator_for_item(settings, item, ignore_quota=True)
    return orch.run_once(dry_run=dry_run)


class SlackBotService:
    """Manages Slack Socket Mode event handlers, interactive actions, and commands."""

    _THREAD_HUNT_TTL_SEC = 72.0 * 3600.0
    _THREAD_HUNT_MAX_ENTRIES = 500

    def __init__(self, settings: Settings | None = None, app: Any = None):
        self.settings = settings or Settings()
        self.authorizer = SlackAuthorizer.from_settings(self.settings)
        self._app = app
        self._handler: Any = None
        self._thread_map_lock = threading.Lock()
        self._thread_hunt_map: OrderedDict[str, tuple[str, float]] = OrderedDict()
        self._hitl_executor = ThreadPoolExecutor(
            max_workers=2, thread_name_prefix="hecate-slack-hitl"
        )
        # Two running jobs plus at most six queued jobs. ThreadPoolExecutor's
        # internal queue is unbounded, so admission is controlled here.
        self._hitl_admission = threading.BoundedSemaphore(value=8)
        self._hitl_jobs_lock = threading.Lock()
        self._hitl_job_keys: set[str] = set()

        if self._app is None and self.is_configured:
            self._init_app()

        if self._app is not None:
            self._register_handlers()

    def _prune_thread_hunt_map_locked(self, now: float) -> None:
        cutoff = now - self._THREAD_HUNT_TTL_SEC
        expired = [ts for ts, (_hid, seen_at) in self._thread_hunt_map.items() if seen_at < cutoff]
        for ts in expired:
            self._thread_hunt_map.pop(ts, None)
        while len(self._thread_hunt_map) > self._THREAD_HUNT_MAX_ENTRIES:
            self._thread_hunt_map.popitem(last=False)

    def _lookup_thread_hunt(self, thread_ts: str) -> str | None:
        if not thread_ts:
            return None
        now = time.monotonic()
        with self._thread_map_lock:
            self._prune_thread_hunt_map_locked(now)
            entry = self._thread_hunt_map.get(thread_ts)
            if entry is None:
                return None
            self._thread_hunt_map.move_to_end(thread_ts)
            return entry[0]

    def register_thread_hunt(self, thread_ts: str, hunt_id: str) -> None:
        """Register a notification thread timestamp to its associated hunt ID."""
        if not thread_ts or not hunt_id:
            return
        now = time.monotonic()
        with self._thread_map_lock:
            self._prune_thread_hunt_map_locked(now)
            self._thread_hunt_map[thread_ts] = (hunt_id, now)
            self._thread_hunt_map.move_to_end(thread_ts)

    def _run_hitl(
        self,
        label: str,
        work: Callable[[], None],
        *,
        report_error: Callable[[str], None],
        dedupe_key: str | None = None,
    ) -> None:
        """Ack-safe background work: never block the Socket Mode listener thread."""

        if not self._hitl_admission.acquire(blocking=False):
            report_error("⚠️ Hecate is busy processing Slack actions. Please retry shortly.")
            return

        if dedupe_key:
            with self._hitl_jobs_lock:
                already_running = dedupe_key in self._hitl_job_keys
                if not already_running:
                    self._hitl_job_keys.add(dedupe_key)
            if already_running:
                self._hitl_admission.release()
                report_error("⏳ This action is already being processed.")
                return

        def _release_admission() -> None:
            if dedupe_key:
                with self._hitl_jobs_lock:
                    self._hitl_job_keys.discard(dedupe_key)
            self._hitl_admission.release()

        def _job() -> None:
            try:
                try:
                    work()
                except DeployBlockedError as exc:
                    report_error(
                        f"🚫 *Live deploy blocked for `{exc.hunt_id}`:* " + "; ".join(exc.reasons)
                    )
                except Exception as exc:
                    log.exception("Slack HITL %s failed", label)
                    report_error(f"⚠️ *{label} failed:* {exc}")
            finally:
                _release_admission()

        try:
            self._hitl_executor.submit(_job)
        except RuntimeError as exc:
            _release_admission()
            log.warning("Could not queue Slack HITL %s: %s", label, exc)
            report_error(f"⚠️ *{label} could not be queued.* Please retry shortly.")

    @property
    def is_configured(self) -> bool:
        """True when both Slack Bot and App tokens are present."""
        return bool(self.settings.slack_bot_token and self.settings.slack_app_token)

    @property
    def app(self) -> Any:
        return self._app

    def _init_app(self) -> None:
        try:
            from slack_bolt import App

            bot_tok = self.settings.slack_bot_token or ""
            self._app = App(token=bot_tok, token_verification_enabled=False)
        except Exception as exc:
            log.warning("Failed to initialize Slack Bolt App: %s", exc)
            self._app = None

    def _register_handlers(self) -> None:
        if self._app is None:
            return

        @self._app.action("hecate_approve_hunt")
        def handle_approve(ack: Any, body: dict[str, Any], client: Any) -> None:
            ack()
            hunt_id = str(body.get("actions", [{}])[0].get("value") or "").strip()
            actor, username, team_id, channel_id = self.authorizer.extract_identity(body)
            decision = self.authorizer.authorize(
                SlackAction.REVIEW,
                actor,
                team_id=team_id,
                channel_id=channel_id,
                target=hunt_id,
                username=username,
            )
            if not decision.allowed:
                log.warning("Slack authorization denied for handle_approve: %s", decision.reason)
                return
            message = body.get("message", {})
            metadata = {
                "hunt_id": hunt_id,
                "channel": (body.get("channel") or {}).get("id"),
                "thread_ts": message.get("ts") or body.get("container", {}).get("message_ts"),
            }
            _open_approve_modal(client, body["trigger_id"], hunt_id, metadata)

        @self._app.action("hecate_deploy_queries")
        def handle_deploy(ack: Any, body: dict[str, Any], say: Any) -> None:
            ack()
            action = body.get("actions", [{}])[0]
            hunt_id = str(action.get("value") or "").strip()
            thread_ts = body.get("message", {}).get("ts") or body.get("container", {}).get(
                "message_ts"
            )
            actor, username, team_id, channel_id = self.authorizer.extract_identity(body)
            decision = self.authorizer.authorize(
                SlackAction.DEPLOY,
                actor,
                team_id=team_id,
                channel_id=channel_id,
                target=hunt_id,
                username=username,
            )
            if not decision.allowed:
                say(
                    text=f"🚫 *Access Denied:* <@{actor}> is not authorized to deploy queries ({decision.reason}).",
                    thread_ts=thread_ts,
                )
                return

            if not is_valid_hunt_id(hunt_id):
                say(text=f"⚠️ *Invalid hunt ID:* `{hunt_id}`", thread_ts=thread_ts)
                return

            user_info = body.get("user", {})
            user_name = user_info.get("username") or user_info.get("name") or "analyst"

            is_dry_run = getattr(self.settings, "siem_deploy_dry_run", True)
            mode_str = "Simulated (Dry-Run)" if is_dry_run else "Live API Push"
            log.info(
                "Slack HITL action: deploy queries for %s by %s (mode=%s)",
                hunt_id,
                user_name,
                mode_str,
            )
            say(
                text=f"⏳ Deploying queries for `{hunt_id}` ({mode_str})…",
                thread_ts=thread_ts,
            )
            actor_mention = user_info.get("id", user_name)

            def _work() -> None:
                deployments = deploy_queries_for_hunt(
                    self.settings.hecate_workspace,
                    hunt_id,
                    dry_run=is_dry_run,
                )
                if not deployments:
                    say(
                        text=(
                            f"⚠️ *No transpiled query files found for `{hunt_id}`* "
                            f"under `queries/{hunt_id}`."
                        ),
                        thread_ts=thread_ts,
                    )
                    return
                rows = []
                for d in deployments:
                    status_icon = "✅" if d.get("ok") else "❌"
                    target = d.get("target")
                    status = d.get("status")
                    rem_id = f" (`{d.get('remote_id')}`)" if d.get("remote_id") else ""
                    rows.append(f"{status_icon} *{target}:* `{status}`{rem_id}")
                say(
                    text=(
                        f"🔍 *SIEM & EDR Query Deployment for `{hunt_id}`*\n"
                        f"*Mode:* `{mode_str}` | *Initiated by:* <@{actor_mention}>\n\n"
                        + "\n".join(rows)
                    ),
                    thread_ts=thread_ts,
                )

            self._run_hitl(
                f"deploy {hunt_id}",
                _work,
                report_error=lambda msg: say(text=msg, thread_ts=thread_ts),
            )

        @self._app.action("hecate_reconcile_drift")
        def handle_reconcile_drift(ack: Any, body: dict[str, Any], say: Any) -> None:
            ack()
            action = body.get("actions", [{}])[0]
            hunt_id = str(action.get("value") or "").strip()
            thread_ts = body.get("message", {}).get("ts") or body.get("container", {}).get(
                "message_ts"
            )
            actor, username, team_id, channel_id = self.authorizer.extract_identity(body)
            decision = self.authorizer.authorize(
                SlackAction.DEPLOY,
                actor,
                team_id=team_id,
                channel_id=channel_id,
                target=hunt_id,
                username=username,
            )
            if not decision.allowed:
                say(
                    text=f"🚫 *Access Denied:* <@{actor}> is not authorized to reconcile queries ({decision.reason}).",
                    thread_ts=thread_ts,
                )
                return

            if not is_valid_hunt_id(hunt_id):
                say(text=f"⚠️ *Invalid hunt ID:* `{hunt_id}`", thread_ts=thread_ts)
                return

            user_info = body.get("user", {})
            user_name = user_info.get("username") or user_info.get("name") or "analyst"

            is_dry_run = getattr(self.settings, "siem_deploy_dry_run", True)
            mode_str = "Simulated (Dry-Run)" if is_dry_run else "Live Push"
            log.info(
                "Slack HITL action: reconcile SIEM drift for %s by %s (mode=%s)",
                hunt_id,
                user_name,
                mode_str,
            )
            say(
                text=f"⏳ Reconciling SIEM drift for `{hunt_id}` ({mode_str})…",
                thread_ts=thread_ts,
            )
            actor_mention = user_info.get("id", user_name)

            def _work() -> None:
                from hecate_runner.siem_drift import reconcile_hunt_queries

                results = reconcile_hunt_queries(
                    self.settings.hecate_workspace,
                    hunt_id,
                    dry_run=is_dry_run,
                    actor=f"slack:{user_name}",
                )
                if not results:
                    say(
                        text=(
                            f"ℹ️ *No drifted queries to reconcile for `{hunt_id}`* "  # noqa: RUF001
                            "(already in sync)."
                        ),
                        thread_ts=thread_ts,
                    )
                    return
                rows = []
                for r in results:
                    icon = "✅" if r.get("ok") else "❌"
                    target = r.get("target")
                    fname = r.get("file")
                    rem_id = f" (`{r.get('remote_id')}`)" if r.get("remote_id") else ""
                    prev = r.get("previous_status")
                    st = r.get("status")
                    rows.append(f"{icon} *{target}* (`{fname}`): `{prev}` ➔ `{st}`{rem_id}")
                say(
                    text=(
                        f"🔄 *SIEM Detection Reconciliation for `{hunt_id}`*\n"
                        f"*Mode:* `{mode_str}` | *Initiated by:* <@{actor_mention}>\n\n"
                        + "\n".join(rows)
                    ),
                    thread_ts=thread_ts,
                )

            self._run_hitl(
                f"reconcile {hunt_id}",
                _work,
                report_error=lambda msg: say(text=msg, thread_ts=thread_ts),
            )

        @self._app.action("hecate_rerun_purple")
        def handle_purple(ack: Any, body: dict[str, Any], say: Any) -> None:
            ack()
            action = body.get("actions", [{}])[0]
            hunt_id = str(action.get("value") or "").strip()
            thread_ts = body.get("message", {}).get("ts") or body.get("container", {}).get(
                "message_ts"
            )
            actor, username, team_id, channel_id = self.authorizer.extract_identity(body)
            decision = self.authorizer.authorize(
                SlackAction.HUNT,
                actor,
                team_id=team_id,
                channel_id=channel_id,
                target=hunt_id,
                username=username,
            )
            if not decision.allowed:
                say(
                    text=f"🚫 *Access Denied:* <@{actor}> is not authorized to run purple team replay ({decision.reason}).",
                    thread_ts=thread_ts,
                )
                return

            if not is_valid_hunt_id(hunt_id):
                say(text=f"⚠️ *Invalid hunt ID:* `{hunt_id}`", thread_ts=thread_ts)
                return

            user_info = body.get("user", {})
            user_name = user_info.get("username") or user_info.get("name") or "analyst"

            log.info("Slack HITL action: purple team replay for %s by %s", hunt_id, user_name)
            say(text=f"⏳ Running purple-team replay for `{hunt_id}`…", thread_ts=thread_ts)
            actor_mention = user_info.get("id", user_name)

            def _work() -> None:
                res = replay_hunt_purple_team(self.settings.hecate_workspace, hunt_id)
                if res.get("ok"):
                    msg = (
                        f"🧪 *Purple Team Replay for `{hunt_id}` Completed*\n"
                        f"• *Requested by:* <@{actor_mention}>\n"
                        f"• *Rules Found:* {res.get('total_rules')}\n"
                        f"• *Independent Checks Passed:* {res.get('passed_rules')}\n"
                        f"• *Failed / Errors:* {res.get('failed_rules', 0)} / "
                        f"{res.get('error_rules', 0)}\n"
                        f"• *Not Assessed:* {res.get('not_assessed_rules', 0)}\n"
                        f"• *Assessed Case Pass Rate:* {res.get('fidelity')}\n"
                        f"• *Synthetic Rule-Event Checks:* {res.get('sample_events_count')} "
                        "events evaluated"
                    )
                else:
                    msg = f"❌ *Purple Team Replay failed for `{hunt_id}`:* {res.get('error')}"
                say(text=msg, thread_ts=thread_ts)

            self._run_hitl(
                f"purple {hunt_id}",
                _work,
                report_error=lambda msg: say(text=msg, thread_ts=thread_ts),
            )

        @self._app.action("hecate_park_hunt")
        def handle_park(ack: Any, body: dict[str, Any], say: Any) -> None:
            ack()
            action = body.get("actions", [{}])[0]
            hunt_id = str(action.get("value") or "").strip()
            thread_ts = body.get("message", {}).get("ts") or body.get("container", {}).get(
                "message_ts"
            )
            actor, username, team_id, channel_id = self.authorizer.extract_identity(body)
            decision = self.authorizer.authorize(
                SlackAction.REVIEW,
                actor,
                team_id=team_id,
                channel_id=channel_id,
                target=hunt_id,
                username=username,
            )
            if not decision.allowed:
                say(
                    text=f"🚫 *Access Denied:* <@{actor}> is not authorized to park or suppress hunts ({decision.reason}).",
                    thread_ts=thread_ts,
                )
                return

            if not is_valid_hunt_id(hunt_id):
                say(text=f"⚠️ *Invalid hunt ID:* `{hunt_id}`", thread_ts=thread_ts)
                return

            user_info = body.get("user", {})
            user_name = user_info.get("username") or user_info.get("name") or "analyst"

            log.info("Slack HITL action: park hunt %s by %s", hunt_id, user_name)
            res = park_hunt(self.settings.hecate_workspace, hunt_id)
            if res.get("ok"):
                msg = (
                    f"⏸️ *Hunt `{hunt_id}` Parked / Suppressed*\n"
                    f"• *Suppressed by:* <@{user_info.get('id', user_name)}>\n"
                    f"• *Status:* `suppressed`\n"
                    f"• Marked as commentary / un-actionable intelligence."
                )
            else:
                msg = f"❌ *Failed to park `{hunt_id}`:* {res.get('error')}"

            say(text=msg, thread_ts=thread_ts)

        @self._app.action("hecate_approve_sweep")
        def handle_approve_sweep(ack: Any, body: dict[str, Any], say: Any) -> None:
            ack()
            action = body.get("actions", [{}])[0]
            sweep_id = str(action.get("value") or "").strip()
            thread_ts = body.get("message", {}).get("ts") or body.get("container", {}).get(
                "message_ts"
            )
            actor, username, team_id, channel_id = self.authorizer.extract_identity(body)
            decision = self.authorizer.authorize(
                SlackAction.SWEEP,
                actor,
                team_id=team_id,
                channel_id=channel_id,
                target=sweep_id,
                username=username,
            )
            if not decision.allowed:
                say(
                    text=f"🚫 *Access Denied:* <@{actor}> is not authorized to approve hunt sweeps ({decision.reason}).",
                    thread_ts=thread_ts,
                )
                return

            user_info = body.get("user", {})
            user_name = user_info.get("username") or user_info.get("name") or "analyst"
            user_id = str(user_info.get("id") or "unknown")

            log.info("Slack HITL action: approve sweep %s by %s", sweep_id, user_name)
            say(text=f"⏳ Executing approved sweep `{sweep_id}`…", thread_ts=thread_ts)

            def _work() -> None:
                from hecate_runner.execution.scheduler import HuntExecutionScheduler

                scheduler = HuntExecutionScheduler(settings=self.settings)
                res = scheduler.execute_sweep(sweep_id, approver=f"slack:{user_id} ({user_name})")
                icon = (
                    "🟢"
                    if res.outcome == "clean"
                    else ("⚠️" if res.outcome == "hits_detected" else "🚨")
                )
                msg = (
                    f"{icon} *Hunt Sweep Executed by <@{user_id}>*\n"
                    f"• *Hunt ID:* `{res.hunt_id}`\n"
                    f"• *Target SIEM:* `{res.target}`\n"
                    f"• *Outcome:* `{res.outcome}`\n"
                    f"• *Matched Events:* `{res.matched_count}`\n"
                    f"• *Detail:* {res.detail}"
                )
                say(text=msg, thread_ts=thread_ts)

            self._run_hitl(
                f"sweep {sweep_id}",
                _work,
                report_error=lambda msg: say(text=msg, thread_ts=thread_ts),
                dedupe_key=f"approve-sweep:{sweep_id}",
            )

        @self._app.action("hecate_reject_sweep")
        def handle_reject_sweep(ack: Any, body: dict[str, Any], say: Any) -> None:
            ack()
            action = body.get("actions", [{}])[0]
            sweep_id = str(action.get("value") or "").strip()
            thread_ts = body.get("message", {}).get("ts") or body.get("container", {}).get(
                "message_ts"
            )
            actor, username, team_id, channel_id = self.authorizer.extract_identity(body)
            decision = self.authorizer.authorize(
                SlackAction.SWEEP,
                actor,
                team_id=team_id,
                channel_id=channel_id,
                target=sweep_id,
                username=username,
            )
            if not decision.allowed:
                say(
                    text=f"🚫 *Access Denied:* <@{actor}> is not authorized to reject hunt sweeps ({decision.reason}).",
                    thread_ts=thread_ts,
                )
                return

            user_info = body.get("user", {})
            user_name = user_info.get("username") or user_info.get("name") or "analyst"
            user_id = str(user_info.get("id") or "unknown")

            log.info("Slack HITL action: reject sweep %s by %s", sweep_id, user_name)
            from hecate_runner.execution.scheduler import HuntExecutionScheduler

            scheduler = HuntExecutionScheduler(settings=self.settings)
            scheduler.reject_sweep(
                sweep_id, reason=f"Rejected via Slack by {user_name}", actor=f"slack:{user_id}"
            )
            msg = f"⏹️ *Hunt Sweep `{sweep_id}` Skipped / Cancelled* by <@{user_id}>"
            say(text=msg, thread_ts=thread_ts)

        @self._app.action("hecate_tune_finding")
        def handle_tune_finding(ack: Any, body: dict[str, Any], say: Any) -> None:
            ack()
            action = body.get("actions", [{}])[0]
            finding_id = str(action.get("value") or "").strip()
            thread_ts = body.get("message", {}).get("ts") or body.get("container", {}).get(
                "message_ts"
            )
            actor, username, team_id, channel_id = self.authorizer.extract_identity(body)
            decision = self.authorizer.authorize(
                SlackAction.TUNE,
                actor,
                team_id=team_id,
                channel_id=channel_id,
                target=finding_id,
                username=username,
            )
            if not decision.allowed:
                say(
                    text=f"🚫 *Access Denied:* <@{actor}> is not authorized to tune detection rules ({decision.reason}).",
                    thread_ts=thread_ts,
                )
                return

            user_info = body.get("user", {})
            user_name = user_info.get("username") or user_info.get("name") or "analyst"
            user_id = str(user_info.get("id") or "unknown")

            log.info(
                "Slack HITL action: auto-tune rule for finding %s by %s",
                finding_id,
                user_name,
            )
            say(text=f"⏳ Auto-tuning rule from finding `{finding_id}`…", thread_ts=thread_ts)

            def _tune_finding_work() -> None:
                from hecate_runner.execution.watermark_store import WatermarkStore
                from hecate_runner.rule_tuner import RuleTuner

                store = WatermarkStore(db_path=self.settings.hunt_executions_db_resolved)
                finding = store.get_finding(finding_id)
                if not finding:
                    say(
                        text=f"❌ *Finding `{finding_id}` not found in ledger.*",
                        thread_ts=thread_ts,
                    )
                    return

                tuner = RuleTuner(workspace=self.settings.hecate_workspace)
                res = tuner.auto_tune_from_finding(finding)

                if res.ok:
                    store.update_finding_tuning(
                        finding_id=finding_id,
                        status="tuned",
                        instruction="Auto-derived from finding",
                        summary=res.action_summary,
                    )
                    diff_snip = f"```diff\n{res.diff[:600]}\n```" if res.diff else ""
                    msg = (
                        f"🛠️ *Sigma Detection Rule Tuned by <@{user_id}>*\n"
                        f"• *Hunt ID:* `{res.hunt_id}`\n"
                        f"• *Finding:* `{finding_id}`\n"
                        f"• *Action:* {res.action_summary}\n"
                        f"• *Re-transpiled Dialects:* "
                        f"{', '.join(f'`{t}`' for t in res.transpiled_targets)}\n"
                        f"{diff_snip}"
                    )
                else:
                    msg = f"⚠️ *Rule Tuning Failed for `{res.hunt_id}`:* {res.error}"

                say(text=msg, thread_ts=thread_ts)

            self._run_hitl(
                f"tune finding {finding_id}",
                _tune_finding_work,
                report_error=lambda msg: say(text=msg, thread_ts=thread_ts),
            )

        def _reviewer(user: dict[str, Any]) -> str:
            name = user.get("username") or user.get("name") or ""
            return f"slack:{user.get('id', 'unknown')}" + (f" ({name})" if name else "")

        def _review_notice(res: dict[str, Any], user_id: str) -> str:
            if not res.get("ok"):
                return f"⚠️ {res.get('error')}"
            verb = "approved" if res.get("status") == "active" else "rejected"
            return (
                f"{'✅' if verb == 'approved' else '🚫'} `{res['hunt_id']}` {verb} by <@{user_id}>"
            )

        def _open_approve_modal(
            client: Any, trigger_id: str, hunt_id: str, metadata: dict[str, Any]
        ) -> None:
            destination = (
                self.settings.github_publishing_repository
                if self.settings.github_publishing_enabled
                else None
            )
            from hecate_runner.lifecycle import find_hunt_path
            from hecate_runner.publish_check import evaluate_saved_hunt

            hunt_path = find_hunt_path(self.settings.hecate_workspace, hunt_id)
            findings: list[dict[str, Any]] = []
            lab_probe: dict[str, Any] | None = None
            if hunt_path is not None:
                content = read_artifact(hunt_path, self.settings.hecate_workspace)
                report = evaluate_saved_hunt(
                    self.settings.hecate_workspace,
                    hunt_id,
                    content,
                )
                findings = [item.to_dict() for item in report.blocking()]
                from hecate_runner.lifecycle import parse_hunt_frontmatter
                from hecate_runner.slack_blocks import _frontmatter_lab_probe

                fm, _, _ = parse_hunt_frontmatter(content)
                lab_probe = _frontmatter_lab_probe(fm)
            client.views_open(
                trigger_id=trigger_id,
                view=build_approve_hunt_modal(
                    hunt_id,
                    json.dumps(metadata),
                    destination=destination,
                    findings=findings,
                    lab_probe=lab_probe,
                ),
            )

        @self._app.action("hecate_pending_approve")
        def handle_pending_approve(ack: Any, body: dict[str, Any], client: Any) -> None:
            ack()
            hunt_id = str(body.get("actions", [{}])[0].get("value") or "").strip()
            actor, username, team_id, channel_id = self.authorizer.extract_identity(body)
            decision = self.authorizer.authorize(
                SlackAction.REVIEW,
                actor,
                team_id=team_id,
                channel_id=channel_id,
                target=hunt_id,
                username=username,
            )
            if not decision.allowed:
                log.warning(
                    "Slack authorization denied for handle_pending_approve: %s", decision.reason
                )
                return
            metadata = {"hunt_id": hunt_id, "response_url": body.get("response_url")}
            _open_approve_modal(client, body["trigger_id"], hunt_id, metadata)

        @self._app.view("hecate_approve_hunt_modal")
        def handle_approve_submission(
            ack: Any, body: dict[str, Any], view: dict[str, Any], client: Any
        ) -> None:
            metadata = json.loads(view.get("private_metadata") or "{}")
            hunt_id = str(metadata.get("hunt_id") or "")
            actor, username, team_id, channel_id = self.authorizer.extract_identity(body)
            decision = self.authorizer.authorize(
                SlackAction.REVIEW,
                actor,
                team_id=team_id,
                channel_id=channel_id or metadata.get("channel"),
                target=hunt_id,
                username=username,
            )
            if not decision.allowed:
                errors = (
                    {"release_checks": f"Access Denied: {decision.reason}"}
                    if self.settings.github_publishing_enabled
                    else {"publish_override": f"Access Denied: {decision.reason}"}
                )
                ack(response_action="errors", errors=errors)
                return

            values = view.get("state", {}).get("values", {})
            publishing = self.settings.github_publishing_enabled
            rights = ""
            if publishing:
                checked = {
                    option.get("value")
                    for option in values.get("release_checks", {})
                    .get("checks", {})
                    .get("selected_options")
                    or []
                }
                rights = str(
                    values.get("release_rights", {}).get("rights", {}).get("value") or ""
                ).strip()
                errors = {}
                if checked != {"privacy", "redistribution"}:
                    errors["release_checks"] = "Both checks are required to publish."
                if len(rights) < 20:
                    errors["release_rights"] = "Say why the source can be republished."
                if errors:
                    ack(response_action="errors", errors=errors)
                    return

            user = body.get("user", {})
            reviewer = _reviewer(user)
            override = str(
                values.get("publish_override", {}).get("override", {}).get("value") or ""
            ).strip()
            res = review_hunt(
                self.settings.hecate_workspace,
                hunt_id,
                approve=True,
                reviewer=reviewer,
                override=override,
            )
            if not res.get("ok"):
                if res.get("needs_override") and "publish_override" in values:
                    ack(
                        response_action="errors",
                        errors={"publish_override": str(res.get("error"))[:150]},
                    )
                elif publishing:
                    ack(
                        response_action="errors",
                        errors={"release_checks": str(res.get("error"))[:150]},
                    )
                else:
                    ack()
                    _post_review_result(client, metadata, f"⚠️ {res.get('error')}")
                return
            ack()

            notice = _review_notice(res, str(user.get("id", "")))

            def _approve_publish_work() -> None:
                final_notice = notice
                if publishing:
                    published = publish_reviewed_hunt(
                        self.settings, hunt_id, reviewer=reviewer, rights_note=rights
                    )
                    if published["ok"]:
                        final_notice += (
                            f"\n*Step 2:* approve "
                            f"<{published['pr_url']}|PR #{published['pr_number']}>"
                            " on GitHub to publish it."
                        )
                    else:
                        final_notice += (
                            f"\n⚠️ Not published: {published['error']}. "
                            f"Retry with `hecate-runner publish {hunt_id}`."
                        )
                _post_review_result(client, metadata, final_notice)

            if publishing:
                self._run_hitl(
                    f"approve publish {hunt_id}",
                    _approve_publish_work,
                    report_error=lambda msg: _post_review_result(client, metadata, msg),
                )
            else:
                _post_review_result(client, metadata, notice)

        def _post_review_result(client: Any, metadata: dict[str, Any], notice: str) -> None:
            if response_url := metadata.get("response_url"):
                from slack_sdk.webhook import WebhookClient

                WebhookClient(response_url).send(
                    replace_original=True,
                    attachments=pending_review_attachments(self.settings, notice=notice),
                )
            elif metadata.get("channel"):
                client.chat_postMessage(
                    channel=metadata["channel"], thread_ts=metadata.get("thread_ts"), text=notice
                )

        @self._app.action("hecate_release_diff")
        def handle_release_diff(ack: Any, body: dict[str, Any], respond: Any) -> None:
            ack()
            hunt_id = str(body.get("actions", [{}])[0].get("value") or "").strip().upper()
            actor, username, team_id, channel_id = self.authorizer.extract_identity(body)
            decision = self.authorizer.authorize(
                SlackAction.READ,
                actor,
                team_id=team_id,
                channel_id=channel_id,
                target=hunt_id,
                username=username,
            )
            if not decision.allowed:
                respond(text=f"🚫 *Access Denied:* {decision.reason}", response_type="ephemeral")
                return

            if not is_valid_hunt_id(hunt_id):
                respond(text="⚠️ Invalid hunt id for release diff.", response_type="ephemeral")
                return
            from hecate_runner.github_publisher import diff_release_snapshots

            diff = diff_release_snapshots(self.settings, hunt_id)
            respond(text=format_release_diff_message(diff), response_type="ephemeral")

        @self._app.action("hecate_pending_reject")
        def handle_pending_reject(ack: Any, body: dict[str, Any], client: Any) -> None:
            ack()
            hunt_id = str(body.get("actions", [{}])[0].get("value") or "").strip()
            actor, username, team_id, channel_id = self.authorizer.extract_identity(body)
            decision = self.authorizer.authorize(
                SlackAction.REVIEW,
                actor,
                team_id=team_id,
                channel_id=channel_id,
                target=hunt_id,
                username=username,
            )
            if not decision.allowed:
                log.warning(
                    "Slack authorization denied for handle_pending_reject: %s", decision.reason
                )
                return
            metadata = json.dumps({"hunt_id": hunt_id, "response_url": body.get("response_url")})
            client.views_open(
                trigger_id=body["trigger_id"], view=build_reject_hunt_modal(hunt_id, metadata)
            )

        @self._app.view("hecate_reject_hunt_modal")
        def handle_reject_submission(ack: Any, body: dict[str, Any], view: dict[str, Any]) -> None:
            metadata = json.loads(view.get("private_metadata") or "{}")
            hunt_id = str(metadata.get("hunt_id") or "")
            actor, username, team_id, channel_id = self.authorizer.extract_identity(body)
            decision = self.authorizer.authorize(
                SlackAction.REVIEW,
                actor,
                team_id=team_id,
                channel_id=channel_id,
                target=hunt_id,
                username=username,
            )
            if not decision.allowed:
                ack(
                    response_action="errors",
                    errors={"reject_reason": f"Access Denied: {decision.reason}"},
                )
                return

            reason = str(
                view.get("state", {})
                .get("values", {})
                .get("reject_reason", {})
                .get("reason", {})
                .get("value")
                or ""
            ).strip()
            if not reason:
                ack(response_action="errors", errors={"reject_reason": "Give a reason."})
                return

            user = body.get("user", {})
            res = review_hunt(
                self.settings.hecate_workspace,
                hunt_id,
                approve=False,
                reviewer=_reviewer(user),
                reason=reason,
            )
            if not res.get("ok"):
                ack(response_action="errors", errors={"reject_reason": str(res.get("error"))})
                return
            ack()

            response_url = metadata.get("response_url")
            if response_url:
                from slack_sdk.webhook import WebhookClient

                WebhookClient(response_url).send(
                    replace_original=True,
                    attachments=pending_review_attachments(
                        self.settings,
                        notice=_review_notice(res, str(user.get("id", ""))),
                    ),
                )

        @self._app.command("/hecate")
        def handle_hecate_command(ack: Any, body: dict[str, Any], respond: Any) -> None:
            ack()
            text = str(body.get("text") or "").strip()
            tokens = text.split()
            subcmd = tokens[0].lower() if tokens else "help"
            user_id = str(body.get("user_id") or "analyst")
            user_name = body.get("user_name")
            channel_id = str(body.get("channel_id") or "")
            channel_name = body.get("channel_name")
            team_id = str(body.get("team_id") or "")

            log.info("Slack slash command /hecate '%s' from %s in %s", text, user_id, channel_id)

            if subcmd in {
                "help",
                "-h",
                "--help",
                "status",
                "pending",
                "review",
                "siem-status",
                "siem",
                "history",
                "drift-history",
            }:
                action = SlackAction.READ
            elif subcmd in {
                "deploy",
                "undeploy",
                "sync",
                "reconcile",
                "reconcile-queries",
                "audit-siem",
                "siem-audit",
            }:
                action = SlackAction.DEPLOY
            elif subcmd in {"rerun", "hunt"}:
                action = SlackAction.HUNT
            elif subcmd == "tune":
                action = SlackAction.TUNE
            else:
                action = SlackAction.READ

            target_arg = tokens[1] if len(tokens) > 1 else None
            decision = self.authorizer.authorize(
                action,
                user_id,
                team_id=team_id,
                channel_id=channel_id,
                channel_name=channel_name,
                target=target_arg,
                username=user_name,
            )
            if not decision.allowed:
                respond(text=f"🚫 *Access Denied:* {decision.reason}")
                return

            if subcmd in {"help", "-h", "--help"}:
                card = build_slash_help_card()
                respond(attachments=card)
                return

            if subcmd == "status":
                card = build_runner_status_card(self.settings)
                respond(attachments=card)
                return

            if subcmd in {"pending", "review"}:
                respond(attachments=pending_review_attachments(self.settings))
                return

            if subcmd == "deploy":
                if len(tokens) < 2:
                    respond(
                        text=(
                            "⚠️ *Usage:* `/hecate deploy <hunt_id> [target]`\n"
                            "• Example: `/hecate deploy H-0868`\n"
                            "• Example: `/hecate deploy H-0868 sentinel_kql`"
                        )
                    )
                    return

                hunt_id = tokens[1].upper()
                if not is_valid_hunt_id(hunt_id):
                    respond(
                        text=f"⚠️ *Invalid hunt ID:* `{hunt_id}`. Hunt IDs must match `H-<digits>` or `HNT-<digits>`."
                    )
                    return

                target = tokens[2].lower() if len(tokens) > 2 else None
                is_dry_run = getattr(self.settings, "siem_deploy_dry_run", True)
                mode_str = "Simulated (Dry-Run)" if is_dry_run else "Live API Push"
                respond(text=f"⏳ Deploying queries for `{hunt_id}` ({mode_str})…")

                def _deploy_work() -> None:
                    deployments = deploy_queries_for_hunt(
                        self.settings.hecate_workspace,
                        hunt_id,
                        dry_run=is_dry_run,
                        target=target,
                    )
                    if not deployments:
                        respond(
                            text=f"⚠️ *No queries found for `{hunt_id}`* under `queries/{hunt_id}`."
                        )
                        return
                    rows = []
                    for d in deployments:
                        icon = "✅" if d.get("ok") else "❌"
                        tgt = d.get("target")
                        st = d.get("status")
                        rem_id = f" (`{d.get('remote_id')}`)" if d.get("remote_id") else ""
                        rows.append(f"{icon} *{tgt}:* `{st}`{rem_id}")
                    respond(
                        text=(
                            f"🔍 *SIEM & EDR Query Deployment for `{hunt_id}`*\n"
                            f"*Mode:* `{mode_str}` | *Initiated by:* <@{user_id}>\n\n"
                            + "\n".join(rows)
                        )
                    )

                self._run_hitl(
                    f"deploy {hunt_id}",
                    _deploy_work,
                    report_error=lambda msg: respond(text=msg),
                )
                return

            if subcmd == "undeploy":
                if len(tokens) < 2:
                    respond(
                        text=(
                            "⚠️ *Usage:* `/hecate undeploy <hunt_id> [target]`\n"
                            "• Example: `/hecate undeploy H-0868`\n"
                            "• Example: `/hecate undeploy H-0868 splunk_spl`"
                        )
                    )
                    return

                hunt_id = tokens[1].upper()
                if not is_valid_hunt_id(hunt_id):
                    respond(
                        text=f"⚠️ *Invalid hunt ID:* `{hunt_id}`. Hunt IDs must match `H-<digits>` or `HNT-<digits>`."
                    )
                    return

                target = tokens[2].lower() if len(tokens) > 2 else None
                is_dry_run = getattr(self.settings, "siem_deploy_dry_run", True)
                mode_str = "Simulated (Dry-Run)" if is_dry_run else "Live Teardown"
                respond(text=f"⏳ Undeploying queries for `{hunt_id}` ({mode_str})…")

                def _undeploy_work() -> None:
                    undeployments = undeploy_queries_for_hunt(
                        self.settings.hecate_workspace,
                        hunt_id,
                        dry_run=is_dry_run,
                        target=target,
                    )
                    if not undeployments:
                        respond(
                            text=f"⚠️ *No queries found for `{hunt_id}`* under `queries/{hunt_id}`."
                        )
                        return
                    rows = []
                    for d in undeployments:
                        icon = "✅" if d.get("ok") else "❌"
                        tgt = d.get("target")
                        st = d.get("status")
                        rem_id = f" (`{d.get('remote_id')}`)" if d.get("remote_id") else ""
                        rows.append(f"{icon} *{tgt}:* `{st}`{rem_id}")
                    respond(
                        text=(
                            f"🗑️ *SIEM & EDR Query Undeployment for `{hunt_id}`*\n"
                            f"*Mode:* `{mode_str}` | *Initiated by:* <@{user_id}>\n\n"
                            + "\n".join(rows)
                        )
                    )

                self._run_hitl(
                    f"undeploy {hunt_id}",
                    _undeploy_work,
                    report_error=lambda msg: respond(text=msg),
                )
                return

            if subcmd == "sync":
                if len(tokens) < 2:
                    respond(
                        text=(
                            "⚠️ *Usage:* `/hecate sync <hunt_id> [target]`\n"
                            "• Example: `/hecate sync H-0868`\n"
                            "• Example: `/hecate sync H-0868 splunk_spl`"
                        )
                    )
                    return

                hunt_id = tokens[1].upper()
                if not is_valid_hunt_id(hunt_id):
                    respond(
                        text=f"⚠️ *Invalid hunt ID:* `{hunt_id}`. Hunt IDs must match `H-<digits>` or `HNT-<digits>`."
                    )
                    return

                target = tokens[2].lower() if len(tokens) > 2 else None
                is_dry_run = getattr(self.settings, "siem_deploy_dry_run", True)
                mode_str = "Simulated (Dry-Run)" if is_dry_run else "Live API Sync"
                respond(text=f"⏳ Syncing queries for `{hunt_id}` ({mode_str})…")

                def _sync_work() -> None:
                    syncs = sync_queries_for_hunt(
                        self.settings.hecate_workspace,
                        hunt_id,
                        dry_run=is_dry_run,
                        target=target,
                    )
                    if not syncs:
                        respond(
                            text=f"⚠️ *No queries found for `{hunt_id}`* under `queries/{hunt_id}`."
                        )
                        return
                    rows = []
                    for s in syncs:
                        icon = (
                            "✅"
                            if s.get("status") in {"in_sync", "dry_run"}
                            else ("⚠️" if s.get("status") == "drift_detected" else "❌")
                        )
                        tgt = s.get("target")
                        st = s.get("status")
                        rem_id = f" (`{s.get('remote_id')}`)" if s.get("remote_id") else ""
                        rows.append(f"{icon} *{tgt}:* `{st}`{rem_id}")
                    respond(
                        text=(
                            f"🔄 *SIEM & EDR Query Synchronization & Drift Check for `{hunt_id}`*\n"
                            f"*Mode:* `{mode_str}` | *Initiated by:* <@{user_id}>\n\n"
                            + "\n".join(rows)
                        )
                    )

                self._run_hitl(
                    f"sync {hunt_id}",
                    _sync_work,
                    report_error=lambda msg: respond(text=msg),
                )
                return

            if subcmd in {"reconcile", "reconcile-queries"}:
                if len(tokens) < 2:
                    respond(
                        text=(
                            "⚠️ *Usage:* `/hecate reconcile <hunt_id> [target]`\n"
                            "• Example: `/hecate reconcile H-0007`\n"
                            "• Example: `/hecate reconcile H-0007 splunk_spl`"
                        )
                    )
                    return

                hunt_id = tokens[1].upper()
                if not is_valid_hunt_id(hunt_id):
                    respond(
                        text=f"⚠️ *Invalid hunt ID:* `{hunt_id}`. Hunt IDs must match `H-<digits>` or `HNT-<digits>`."
                    )
                    return

                target = tokens[2].lower() if len(tokens) > 2 else None
                is_dry_run = getattr(self.settings, "siem_deploy_dry_run", True)
                mode_str = "Simulated (Dry-Run)" if is_dry_run else "Live Push"
                respond(text=f"⏳ Reconciling SIEM drift for `{hunt_id}` ({mode_str})…")

                def _reconcile_work() -> None:
                    from hecate_runner.siem_drift import reconcile_hunt_queries

                    results = reconcile_hunt_queries(
                        self.settings.hecate_workspace,
                        hunt_id,
                        target=target,
                        dry_run=is_dry_run,
                        actor=f"slack:{user_id}",
                    )
                    reconciled = [r for r in results if r.get("ok")]
                    rows = [
                        f"• `{r.get('target')}` ({r.get('file')}): `{r.get('previous_status')}` ➔ `in_sync`"
                        for r in reconciled
                    ]
                    rows_text = "\n".join(rows) if rows else "No drifted or missing queries found."
                    respond(
                        text=(
                            f"🔄 *SIEM Reconciliation for `{hunt_id}`*\n"
                            f"*Mode:* `{mode_str}` | *Initiated by:* <@{user_id}>\n\n"
                            f"{rows_text}"
                        )
                    )

                self._run_hitl(
                    f"reconcile {hunt_id}",
                    _reconcile_work,
                    report_error=lambda msg: respond(text=msg),
                )
                return

            if subcmd in {"audit-siem", "siem-audit"}:
                target = tokens[1].lower() if len(tokens) > 1 else None
                is_dry_run = getattr(self.settings, "siem_deploy_dry_run", True)
                mode_str = "Simulated (Dry-Run)" if is_dry_run else "Live API"
                respond(text=f"⏳ Auditing SIEM/EDR queries ({mode_str})…")

                def _audit_work() -> None:
                    from hecate_runner.siem_drift import audit_workspace_queries

                    report = audit_workspace_queries(
                        self.settings.hecate_workspace,
                        target=target,
                        dry_run=is_dry_run,
                        trigger=f"slack:{user_id}",
                    )
                    respond(
                        text=(
                            f"🔍 *SIEM & EDR Detection-as-Code Audit*\n"
                            f"*Mode:* `{mode_str}` | *Initiated by:* <@{user_id}>\n\n"
                            f"• *Hunts Audited:* `{report.get('total_hunts', 0)}`\n"
                            f"• *Total Queries:* `{report.get('total_queries', 0)}`\n"
                            f"• *In-Sync:* `{report.get('in_sync_count', 0)}`\n"
                            f"• *Drifted:* `{report.get('drifted_count', 0)}`\n"
                            f"• *Missing in SIEM:* `{report.get('missing_count', 0)}`\n"
                        )
                    )

                self._run_hitl(
                    "audit-siem",
                    _audit_work,
                    report_error=lambda msg: respond(text=msg),
                )
                return

            if subcmd in {"siem-status", "siem"}:
                from hecate_runner.siem_drift import get_drift_history, get_siem_drift_metrics
                from hecate_runner.slack_blocks import build_siem_status_card

                metrics = get_siem_drift_metrics(self.settings.hecate_workspace, days=7)
                recent_history = get_drift_history(self.settings.hecate_workspace, limit=5)
                card = build_siem_status_card(self.settings, metrics, recent_history)
                respond(attachments=card)
                return

            if subcmd in {"history", "drift-history"}:
                history_hunt = tokens[1].upper() if len(tokens) > 1 else None
                from hecate_runner.siem_drift import get_drift_history
                from hecate_runner.slack_blocks import build_siem_history_card

                history = get_drift_history(
                    self.settings.hecate_workspace, hunt_id=history_hunt, limit=10
                )
                card = build_siem_history_card(history_hunt, history)
                respond(attachments=card)
                return

            if subcmd == "rerun":
                if len(tokens) < 2:
                    respond(
                        text="⚠️ *Usage:* `/hecate rerun <hunt_id>` (e.g. `/hecate rerun H-0868`)"
                    )
                    return

                hunt_id = tokens[1].upper()
                if not is_valid_hunt_id(hunt_id):
                    respond(
                        text=f"⚠️ *Invalid hunt ID:* `{hunt_id}`. Hunt IDs must match `H-<digits>` or `HNT-<digits>`."
                    )
                    return

                respond(text=f"⏳ Running purple-team replay for `{hunt_id}`…")

                def _rerun_work() -> None:
                    res = replay_hunt_purple_team(self.settings.hecate_workspace, hunt_id)
                    if res.get("ok"):
                        msg = (
                            f"🧪 *Purple Team Replay for `{hunt_id}` Completed*\n"
                            f"• *Requested by:* <@{user_id}>\n"
                            f"• *Rules Found:* {res.get('total_rules')}\n"
                            f"• *Independent Checks Passed:* {res.get('passed_rules')}\n"
                            f"• *Failed / Errors:* {res.get('failed_rules', 0)} / {res.get('error_rules', 0)}\n"
                            f"• *Not Assessed:* {res.get('not_assessed_rules', 0)}\n"
                            f"• *Assessed Case Pass Rate:* {res.get('fidelity')}\n"
                            f"• *Synthetic Rule-Event Checks:* {res.get('sample_events_count')} events evaluated"
                        )
                    else:
                        msg = f"❌ *Purple Team Replay failed for `{hunt_id}`:* {res.get('error')}"
                    respond(text=msg)

                self._run_hitl(
                    f"rerun {hunt_id}",
                    _rerun_work,
                    report_error=lambda msg: respond(text=msg),
                )
                return

            if subcmd == "hunt":
                if len(tokens) < 2:
                    respond(
                        text=(
                            "⚠️ *Usage:* `/hecate hunt <topic_or_cve>`\n"
                            "• Example: `/hecate hunt Akira Ransomware`\n"
                            "• Example: `/hecate hunt CVE-2024-38077`"
                        )
                    )
                    return

                topic = " ".join(tokens[1:])
                respond(
                    text=(
                        f"🚀 *Ad-hoc Hunt Initiated:* Launching autonomous research & hypothesis pipeline for *{topic}*...\n"
                        f"_Processing within workspace `{self.settings.hecate_workspace.name}`..._"
                    )
                )

                def _hunt_work() -> None:
                    res = execute_adhoc_hunt(self.settings, topic=topic)
                    if getattr(res, "ok", False) and getattr(res, "hunt_id", None):
                        finish_msg = (
                            f"✅ *Ad-hoc Hunt Completed: `{res.hunt_id}`*\n"
                            f"• *Topic:* {topic}\n"
                            f"• *Draft Path:* `{res.draft_path}`\n"
                            f"• *Research ID:* `{res.research_id or 'none'}`"
                        )
                    else:
                        outcome = getattr(res, "outcome", "error")
                        detail = getattr(res, "detail", "")
                        finish_msg = f"⚠️ *Ad-hoc Hunt finished with status `{outcome}`:* {detail}"
                    respond(text=finish_msg)

                self._run_hitl(
                    f"hunt {topic}",
                    _hunt_work,
                    report_error=lambda msg: respond(text=msg),
                )
                return

            if subcmd == "tune":
                if len(tokens) < 3:
                    respond(
                        text=(
                            "⚠️ *Usage:* `/hecate tune <hunt_id> <instruction>`\n"
                            "• Example: `/hecate tune H-0868 exclude svchost.exe with parent services.exe`\n"
                            "• Example: `/hecate tune H-0868 filter path C:\\Program Files\\AdminTools`"
                        )
                    )
                    return

                hunt_id = tokens[1].upper()
                if not is_valid_hunt_id(hunt_id):
                    respond(
                        text=f"⚠️ *Invalid hunt ID:* `{hunt_id}`. Hunt IDs must match `H-<digits>` or `HNT-<digits>`."
                    )
                    return

                instruction = " ".join(tokens[2:])
                respond(text=f"⏳ Tuning rule for `{hunt_id}`…")

                def _tune_work() -> None:
                    from hecate_runner.rule_tuner import RuleTuner

                    tuner = RuleTuner(self.settings.hecate_workspace)
                    tune_res = tuner.tune_hunt_rule(hunt_id, instruction)
                    if tune_res.ok:
                        purple_res = replay_hunt_purple_team(
                            self.settings.hecate_workspace, hunt_id
                        )
                        fidelity = (
                            purple_res.get("fidelity", "unavailable")
                            if purple_res.get("ok")
                            else "N/A"
                        )
                        passed = purple_res.get("passed_rules", 0) if purple_res.get("ok") else 0
                        total = purple_res.get("total_rules", 0) if purple_res.get("ok") else 0
                        purple_summary = (
                            f"{passed}/{total} independent checks passed; "
                            f"{purple_res.get('not_assessed_rules', 0)} not assessed; "
                            f"{purple_res.get('failed_rules', 0)} failed; "
                            f"{purple_res.get('error_rules', 0)} errors ({fidelity} of assessed cases). "
                            "Live detection remains unverified."
                        )

                        gh_summary = ""
                        if self.settings.github_publishing_enabled:
                            try:
                                from hecate_runner.github_publisher import enqueue_hunt, sync_outbox

                                enqueue_hunt(self.settings, hunt_id)
                                pub_results = sync_outbox(self.settings, max_items=1)
                                for pr in pub_results:
                                    if pr.hunt_id == hunt_id:
                                        if pr.pr_url:
                                            gh_summary = (
                                                f"\n• *GitHub Pull Request:* "
                                                f"<{pr.pr_url}|PR #{pr.pr_number}> updated "
                                                f"(`{pr.digest[:8]}`)"
                                            )
                                        else:
                                            gh_summary = (
                                                f"\n• *GitHub Outbox:* Enqueued revision "
                                                f"(`{pr.digest[:8]}`)"
                                            )
                                        break
                            except Exception as gh_err:
                                log.warning("Failed to sync GitHub PR for %s: %s", hunt_id, gh_err)
                                gh_summary = f"\n• *GitHub PR Sync:* Warning: {gh_err}"

                        targets_str = (
                            ", ".join(f"`{t}`" for t in tune_res.transpiled_targets) or "None"
                        )
                        sub_warn_str = ""
                        if tune_res.subsumption_warnings:
                            sub_warn_str = "\n⚠️ *Subsumption Warning:* " + "; ".join(
                                tune_res.subsumption_warnings
                            )

                        msg = (
                            f"🛠️ *Sigma Rule Tuned & Autonomous Validation Completed for `{hunt_id}`*\n"
                            f"• *Analyst Instruction:* _{instruction}_\n"
                            f"• *Action Taken:* {tune_res.action_summary}\n"
                            f"• *Updated Telemetry Targets:* {targets_str}\n"
                            f"• *Purple-Team Validation:* {purple_summary}"
                            f"{gh_summary}"
                            f"{sub_warn_str}\n\n"
                            f"```diff\n{tune_res.diff}\n```"
                        )
                    else:
                        msg = f"❌ *Rule tuning failed for `{hunt_id}`:* {tune_res.error}"

                    respond(text=msg)

                self._run_hitl(
                    f"tune {hunt_id}",
                    _tune_work,
                    report_error=lambda msg: respond(text=msg),
                )
                return

            respond(
                text=f"❓ Unknown command `/hecate {subcmd}`. Type `/hecate help` for available commands."
            )

        @self._app.event("app_mention")
        def handle_app_mention(body: dict[str, Any], say: Any, client: Any = None) -> None:
            handle_thread_message(body, say, client=client)

        @self._app.event("message")
        def handle_thread_message(body: dict[str, Any], say: Any, client: Any = None) -> None:
            event = body.get("event", {})
            if event.get("subtype") or event.get("bot_id"):
                return
            is_mention = event.get("type") == "app_mention"
            thread_ts = event.get("thread_ts")
            if not thread_ts:
                if is_mention:
                    thread_ts = event.get("ts")
                else:
                    return

            text = str(event.get("text") or "").strip()
            if not text:
                return

            # Require explicit tuning commands instead of treating every reply as an instruction
            tuning_instruction = extract_tuning_instruction(text)
            if tuning_instruction is None:
                if not is_mention:
                    return
                cleaned = re.sub(
                    r"^(?:<@[A-Z0-9]+>\s*|@hecate\s*[:,]?\s*)", "", text, flags=re.IGNORECASE
                ).strip()
                if cleaned.lower() in {"help", "-h", "--help"}:
                    say(
                        text=(
                            "ℹ️ *Hecate HITL Rule Tuning Commands:*\n"  # noqa: RUF001
                            "• `tune: exclude svchost.exe with parent services.exe`\n"
                            "• `exclude: Image == 'powershell.exe'`\n"
                            "• `filter: CommandLine contains '/test'`\n"
                            "• `@hecate tune H-0100 exclude cmd.exe`"
                        ),
                        thread_ts=thread_ts,
                    )
                    return
                say(
                    text=(
                        "⚠️ *Unrecognized instruction.* To tune a detection rule, please use an explicit command like:\n"
                        "• `tune: exclude svchost.exe with parent services.exe`\n"
                        "• `exclude: Image == 'powershell.exe'`\n"
                        "• `filter: CommandLine contains '/update'`\n"
                        "• `@hecate tune H-0100 exclude svchost.exe`"
                    ),
                    thread_ts=thread_ts,
                )
                return

            user_id, username, team_id, channel_id = self.authorizer.extract_identity(
                body, event=event
            )

            # Resolve hunt ID
            hunt_id = self._lookup_thread_hunt(thread_ts)
            if not hunt_id:
                h_match = re.search(r"(?i)\b((?:H|HNT)-[A-Z0-9_-]+)\b", text)
                if h_match:
                    hunt_id = h_match.group(1).upper()

            if not hunt_id and client:
                try:
                    channel = event.get("channel")
                    resp = client.conversations_replies(channel=channel, ts=thread_ts, limit=1)
                    messages = resp.get("messages", [])
                    if messages:
                        parent_text = messages[0].get("text", "")
                        h_match = re.search(r"(?i)\b((?:H|HNT)-[A-Z0-9_-]+)\b", parent_text)
                        if h_match:
                            hunt_id = h_match.group(1).upper()
                            self.register_thread_hunt(thread_ts, hunt_id)
                except Exception as c_err:
                    log.debug("Thread parent lookup failed: %s", c_err)

            if not hunt_id:
                if is_mention:
                    say(
                        text=(
                            "⚠️ *Could not identify hunt ID for tuning.* "
                            "Please specify the hunt ID (e.g. `@hecate tune H-0700 exclude svchost.exe with parent services.exe`) "
                            "or reply in an active hunt notification thread."
                        ),
                        thread_ts=thread_ts,
                    )
                return

            if not is_valid_hunt_id(hunt_id):
                say(text=f"⚠️ *Invalid hunt ID:* `{hunt_id}`", thread_ts=thread_ts)
                return

            decision = self.authorizer.authorize(
                SlackAction.TUNE,
                user_id,
                team_id=team_id,
                channel_id=channel_id,
                target=hunt_id,
                username=username,
            )
            if not decision.allowed:
                say(
                    text=f"🚫 *Access Denied:* <@{user_id}> is not authorized to tune detection rules ({decision.reason}).",
                    thread_ts=thread_ts,
                )
                return

            log.info(
                "Conversational HITL rule tuning for %s from %s: '%s'",
                hunt_id,
                user_id,
                tuning_instruction,
            )
            say(
                text=f"⏳ Tuning `{hunt_id}` from thread instruction…",
                thread_ts=thread_ts,
            )

            def _thread_tune_work() -> None:
                from hecate_runner.rule_tuner import RuleTuner

                tuner = RuleTuner(self.settings.hecate_workspace)
                res = tuner.tune_hunt_rule(hunt_id, tuning_instruction)

                if res.ok:
                    purple_res = replay_hunt_purple_team(self.settings.hecate_workspace, hunt_id)
                    fidelity = (
                        purple_res.get("fidelity", "unavailable") if purple_res.get("ok") else "N/A"
                    )
                    passed = purple_res.get("passed_rules", 0) if purple_res.get("ok") else 0
                    total = purple_res.get("total_rules", 0) if purple_res.get("ok") else 0
                    purple_summary = (
                        f"{passed}/{total} independent checks passed; "
                        f"{purple_res.get('not_assessed_rules', 0)} not assessed; "
                        f"{purple_res.get('failed_rules', 0)} failed; "
                        f"{purple_res.get('error_rules', 0)} errors ({fidelity} of assessed cases). "
                        "Live detection remains unverified."
                    )

                    gh_summary = ""
                    if self.settings.github_publishing_enabled:
                        try:
                            from hecate_runner.github_publisher import enqueue_hunt, sync_outbox

                            enqueue_hunt(self.settings, hunt_id)
                            pub_results = sync_outbox(self.settings, max_items=1)
                            for pr in pub_results:
                                if pr.hunt_id == hunt_id:
                                    if pr.pr_url:
                                        gh_summary = (
                                            f"\n• *GitHub Pull Request:* "
                                            f"<{pr.pr_url}|PR #{pr.pr_number}> updated "
                                            f"(`{pr.digest[:8]}`)"
                                        )
                                    else:
                                        gh_summary = (
                                            f"\n• *GitHub Outbox:* Enqueued revision "
                                            f"(`{pr.digest[:8]}`)"
                                        )
                                    break
                        except Exception as gh_err:
                            log.warning(
                                "Failed to sync GitHub PR for %s after tuning: %s",
                                hunt_id,
                                gh_err,
                            )
                            gh_summary = f"\n• *GitHub PR Sync:* Warning: {gh_err}"

                    targets_str = ", ".join(f"`{t}`" for t in res.transpiled_targets) or "None"
                    msg = (
                        f"🛠️ *Sigma Rule Tuned & Re-Transpiled for `{hunt_id}`*\n"
                        f"• *Analyst Instruction:* _{tuning_instruction}_\n"
                        f"• *Action Taken:* {res.action_summary}\n"
                        f"• *Updated Telemetry Targets:* {targets_str}\n"
                        f"• *Purple-Team Validation:* {purple_summary}"
                        f"{gh_summary}\n\n"
                        f"```diff\n{res.diff}\n```"
                    )
                else:
                    msg = (
                        f"⚠️ *Rule Tuning Note for `{hunt_id}`:* {res.error}\n"
                        f"_Try instructions like 'Exclude svchost.exe', "
                        f"'Filter out CommandLine /update', or 'Add Image pwsh.exe'._"
                    )

                say(text=msg, thread_ts=thread_ts)

            self._run_hitl(
                f"thread tune {hunt_id}",
                _thread_tune_work,
                report_error=lambda msg: say(text=msg, thread_ts=thread_ts),
            )

    def start(self) -> None:
        """Start the Socket Mode handler loop."""
        if not self.is_configured or self._app is None:
            log.warning("Slack Bot not configured with valid tokens; start() is a no-op.")
            return

        from slack_bolt.adapter.socket_mode import SocketModeHandler

        app_tok = self.settings.slack_app_token or ""
        self._handler = SocketModeHandler(self._app, app_tok)
        log.info("Starting Hecate Slack Socket Mode Bot...")
        self._handler.start()

    def close(self) -> None:
        """Close the Socket Mode connection."""
        if self._handler:
            self._handler.close()
            self._handler = None
        self._hitl_executor.shutdown(wait=False, cancel_futures=True)
