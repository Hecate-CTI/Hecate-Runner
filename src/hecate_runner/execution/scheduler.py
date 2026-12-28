"""Autonomous Hunt Execution Scheduler for recurring production sweeps.

Discovers active hunts, matches them against target SIEM dialects, determines
execution eligibility based on watermarks, stages sweeps for human approval,
and invokes the SafeExecutionGate.
"""

from __future__ import annotations

import json
import logging
import uuid
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from hecate_runner.config import Settings
from hecate_runner.execution.safe_gate import SafeExecutionGate, SafeExecutionResult
from hecate_runner.execution.watermark_store import StagedSweep, WatermarkStore
from hecate_runner.lifecycle import (
    find_hunt_path,
    normalize_lifecycle_state,
    parse_hunt_frontmatter,
    record_hunt_execution,
)
from hecate_runner.query_execution import ProposedQuery, QueryProvider, get_provider

log = logging.getLogger(__name__)

# File extension mappings for supported SIEM backends
DIALECT_EXTENSIONS: dict[str, tuple[str, ...]] = {
    "splunk": (".spl",),
    "sentinel": (".kql",),
    "elastic": (".eql",),
    "crowdstrike": (".cql",),
    "mock": (".spl", ".kql", ".eql", ".cql"),
}

#: path -> (mtime_ns, canonical_status, hunt_id, title, frontmatter)
_HUNT_FM_CACHE: dict[str, tuple[int, str, str, str, dict[str, Any]]] = {}


def _is_explicit_lab_event(event: Any) -> bool:
    """Identify marked lab events without guessing about unmarked telemetry."""
    if not isinstance(event, dict):
        return False
    documents = [event]
    for key in ("_source", "_raw"):
        value = event.get(key)
        if isinstance(value, str):
            try:
                value = json.loads(value)
            except (ValueError, TypeError):
                continue
        if isinstance(value, dict):
            documents.append(value)
    for row in documents:
        marker = row.get("_hecate_synthetic")
        if marker is True or str(marker).strip().lower() in {"true", "1", "yes"}:
            return True
        if row.get("hecate_bas_run_id"):
            return True
        index = str(row.get("index") or row.get("_index") or "").lower()
        if index.startswith(
            ("hecate_synthetic", "hecate-synthetic", "hecate-bas-lab", "hecate-hunts-lab")
        ):
            return True
    return False


class HuntExecutionScheduler:
    """Discovers, schedules, stages, and executes hunting sweeps across active hunts."""

    def __init__(
        self,
        settings: Settings | None = None,
        provider: QueryProvider | None = None,
        notify_fn: Callable[[list[dict[str, Any]] | str], None] | None = None,
    ):
        self.settings = settings or Settings()
        self.workspace = self.settings.hecate_workspace
        self.store = WatermarkStore(self.settings.hunt_executions_db_resolved)
        self.notify_fn = notify_fn

        if provider is not None:
            self.provider = provider
        else:
            self.provider = get_provider(
                self.settings.query_provider,
                hecate_bin=self.settings.hecate_bin_resolved,
                workspace=self.workspace,
                max_time_range_days=self.settings.max_query_time_range_days,
                max_limit=self.settings.max_query_limit,
                env_overrides=self.settings.query_provider_env(),
            )

        self.gate = SafeExecutionGate(
            self.provider,
            max_auto_fetch=self.settings.auto_hunt_max_fetch,
            max_time_range_days=self.settings.max_query_time_range_days,
            max_limit=self.settings.max_query_limit,
        )

        if self.notify_fn is None and (
            self.settings.slack_bot_token or self.settings.slack_webhook_url
        ):
            try:
                from hecate_runner.notifications import SlackNotificationRouter

                notifier = SlackNotificationRouter(self.settings)
                if notifier.is_configured:
                    # One channel per sweep message. Prefer threat-hunting
                    # (operational findings); fall back to hunts-exec.
                    channel = (
                        self.settings.slack_channel_threat_hunting
                        or self.settings.slack_channel_hunts_exec
                        or "#all-hecate-hunt"
                    )

                    def _notify(
                        b: list[dict[str, Any]] | str,
                        *,
                        _channel: str = channel,
                        _notifier: SlackNotificationRouter = notifier,
                    ) -> None:
                        is_attachment = isinstance(b, list) and len(b) > 0 and "color" in b[0]
                        _notifier.post_message(
                            _channel,
                            "Hecate Auto Hunt Notification",
                            blocks=None if is_attachment else (b if isinstance(b, list) else None),
                            attachments=b if isinstance(b, list) and is_attachment else None,
                        )

                    self.notify_fn = _notify
            except Exception as exc:
                log.debug("Could not initialize default SlackNotifier for scheduler: %s", exc)

    @classmethod
    def clear_frontmatter_cache(cls) -> None:
        """Drop cached hunt frontmatter (tests / lifecycle bulk edits)."""
        _HUNT_FM_CACHE.clear()

    def discover_active_hunts(self) -> list[dict[str, Any]]:
        """Find all hunts with status: active and associated query files in the workspace.

        Frontmatter is cached by file mtime so cadence sweeps do not re-parse
        every markdown body when nothing changed.
        """
        hunts_dir = self.workspace / "hunts"
        if not hunts_dir.exists():
            return []

        active_hunts = []
        target = self.provider.name.lower()
        allowed_exts = DIALECT_EXTENSIONS.get(target, (".spl", ".kql", ".eql", ".cql"))
        watermarks = self.store.get_watermarks_map()
        live_keys: set[str] = set()

        for hunt_file in sorted(hunts_dir.glob("**/*.md")):
            try:
                key = str(hunt_file.resolve())
                live_keys.add(key)
                mtime_ns = hunt_file.stat().st_mtime_ns
                cached = _HUNT_FM_CACHE.get(key)
                if cached is not None and cached[0] == mtime_ns:
                    canonical, hunt_id, title, fm = cached[1], cached[2], cached[3], cached[4]
                else:
                    content = hunt_file.read_text(encoding="utf-8")
                    fm, _, _ = parse_hunt_frontmatter(content)
                    status = str(fm.get("status") or "")
                    try:
                        canonical = normalize_lifecycle_state(status)
                    except ValueError:
                        _HUNT_FM_CACHE.pop(key, None)
                        continue
                    hunt_id = str(fm.get("hunt_id") or hunt_file.stem).upper()
                    title = str(fm.get("title") or "")
                    _HUNT_FM_CACHE[key] = (mtime_ns, canonical, hunt_id, title, fm)

                if canonical != "active":
                    continue

                query_dir = self.workspace / "queries" / hunt_id
                query_files: list[Path] = []
                if query_dir.exists():
                    for ext in allowed_exts:
                        query_files.extend(sorted(query_dir.glob(f"*{ext}")))

                watermark = watermarks.get(hunt_id)
                active_hunts.append(
                    {
                        "hunt_id": hunt_id,
                        "title": title,
                        "path": hunt_file,
                        "query_files": query_files,
                        "watermark": watermark,
                        "frontmatter": fm,
                    }
                )
            except Exception as exc:
                log.warning("Skipping unreadable hunt file %s: %s", hunt_file, exc)

        for stale in set(_HUNT_FM_CACHE) - live_keys:
            _HUNT_FM_CACHE.pop(stale, None)

        return active_hunts

    def check_eligibility(self, hunt_meta: dict[str, Any], force: bool = False) -> bool:
        """Check whether an active hunt is due for a scheduled sweep."""
        if force:
            return True

        if not hunt_meta.get("query_files"):
            return False

        watermark = hunt_meta.get("watermark")
        if watermark is None:
            return True

        try:
            last_run = datetime.fromisoformat(watermark.last_executed_at)
            elapsed = datetime.now(UTC) - last_run
            cadence = timedelta(hours=self.settings.auto_hunt_cadence_hours)
            return elapsed >= cadence
        except Exception:
            return True

    def stage_sweeps(
        self,
        hunt_id: str | None = None,
        *,
        force: bool = False,
        time_range_days: int | None = None,
    ) -> list[StagedSweep]:
        """Stage sweeps for eligible active hunts awaiting approval."""
        self.store.expire_stale_pending_sweeps()
        active_hunts = self.discover_active_hunts()
        staged: list[StagedSweep] = []
        lookback = time_range_days or self.settings.auto_hunt_default_lookback_days

        for h in active_hunts:
            h_id = h["hunt_id"]
            if hunt_id and h_id != hunt_id.upper():
                continue

            if not self.check_eligibility(h, force=force):
                log.debug("Hunt %s is not yet eligible for scheduled sweep", h_id)
                continue

            q_files: list[Path] = h["query_files"]
            if not q_files:
                log.info(
                    "Active hunt %s has no query files for dialect %s", h_id, self.provider.name
                )
                continue

            from hecate_runner.execution.attack_sequence import (
                build_composite_query_preview,
                sort_and_group_queries,
            )

            # Sort and group query files across attack progression stages
            stage_queries = sort_and_group_queries(q_files)
            primary_file = stage_queries[0]["query_file"] if stage_queries else q_files[0].name
            primary_text = (
                stage_queries[0]["query_text"]
                if stage_queries
                else q_files[0].read_text(encoding="utf-8").strip()
            )

            is_composite = (
                getattr(self.settings, "auto_hunt_composite_sweeps", True)
                and len(stage_queries) > 1
            )
            query_file_label = (
                f"composite ({len(stage_queries)} stages)" if is_composite else primary_file
            )
            display_text = (
                build_composite_query_preview(stage_queries) if is_composite else primary_text
            )

            sweep, created = self.store.stage_sweep_once(
                hunt_id=h_id,
                target_siem=self.provider.name,
                query_file=query_file_label,
                query_text=display_text,
                time_range_days=lookback,
                justification=(
                    f"Scheduled composite attack sequence sweep against {self.provider.name}"
                    if is_composite
                    else f"Scheduled sweep against {self.provider.name}"
                ),
                composite_queries=stage_queries if is_composite else [],
            )
            if created:
                staged.append(sweep)
                log.info("Staged sweep %s for hunt %s", sweep.sweep_id, h_id)

        # One digest for the whole staging batch (not a card per hunt).
        if (
            staged
            and self.notify_fn
            and self.settings.auto_hunt_approval_required
            and self.settings.slack_notify_staged_sweeps
        ):
            try:
                from hecate_runner.slack_blocks import (
                    build_staged_sweep_card,
                    build_staged_sweeps_digest_card,
                )

                titles = {
                    h["hunt_id"]: str(h.get("title") or "")
                    for h in active_hunts
                    if h.get("hunt_id")
                }
                if len(staged) == 1:
                    blocks = build_staged_sweep_card(
                        staged[0], title=titles.get(staged[0].hunt_id, "")
                    )
                else:
                    blocks = build_staged_sweeps_digest_card(staged, titles=titles)
                self.notify_fn(blocks)
            except Exception as exc:
                log.warning("Could not dispatch staged sweep Slack digest (%s)", exc)

        return staged

    def execute_sweep(
        self,
        sweep_id_or_hunt_id: str,
        *,
        approver: str = "analyst",
        force_raw: bool = False,
    ) -> SafeExecutionResult:
        """Execute a staged sweep through the SafeExecutionGate and sync state."""
        staged = self.store.get_staged_sweep(sweep_id_or_hunt_id)
        now_dt = datetime.now(UTC)

        if staged is None:
            # If a hunt_id was passed directly, try staging on the fly
            clean_id = sweep_id_or_hunt_id.upper()
            staged_list = self.stage_sweeps(hunt_id=clean_id, force=True)
            staged = staged_list[0] if staged_list else self.store.get_staged_sweep(clean_id)
            if staged is None:
                return SafeExecutionResult(
                    hunt_id=clean_id,
                    target=self.provider.name,
                    outcome="error",
                    detail=f"No staged sweep found and could not stage sweep for {clean_id}",
                    executed_at=now_dt.isoformat(),
                )
        claimed = self.store.claim_sweep_execution(staged.sweep_id, approver)
        if claimed is None:
            return SafeExecutionResult(
                hunt_id=staged.hunt_id,
                target=staged.target_siem,
                outcome="error",
                detail=(
                    f"Sweep {staged.sweep_id} is not pending approval or has already "
                    "been claimed by another worker."
                ),
                executed_at=now_dt.isoformat(),
            )
        staged = claimed

        window_start = (now_dt - timedelta(days=staged.time_range_days)).isoformat()
        window_end = now_dt.isoformat()

        # Execute via COUNT-FIRST Safe Execution Gate (composite sequence or single query)
        try:
            if staged.composite_queries and len(staged.composite_queries) > 1:
                result = self.gate.execute_composite_sweep(
                    hunt_id=staged.hunt_id,
                    target=staged.target_siem,
                    composite_queries=staged.composite_queries,
                    time_range_days=staged.time_range_days,
                    force_raw=force_raw,
                )
            else:
                proposed = ProposedQuery(
                    hunt_id=staged.hunt_id,
                    data_source=staged.target_siem,
                    query_text=staged.query_text,
                    time_range_days=staged.time_range_days,
                    limit=self.settings.max_query_limit,
                    justification=staged.justification,
                )
                result = self.gate.execute_safely(proposed, force_raw=force_raw)
        except Exception:
            self.store.mark_sweep_status(staged.sweep_id, status="failed")
            raise

        # Record completion immediately after the SIEM call, before local
        # document enrichment or notification work can fail.
        self.store.mark_sweep_status(
            staged.sweep_id,
            status="executed",
            actor=approver,
            outcome=result.outcome,
            matched_count=result.matched_count,
        )

        # Keep repeated clean results in the durable sweep store rather than
        # appending identical entries to hunt documents on every scheduled run.
        previous = self.store.get_watermark(staged.hunt_id)
        repeat_clean = (
            previous is not None
            and previous.target_siem == staged.target_siem
            and previous.query_file == staged.query_file
            and previous.last_outcome == "clean"
            and result.outcome == "clean"
            and result.matched_count == 0
        )

        # Update watermark in SQLite
        self.store.update_watermark(
            hunt_id=staged.hunt_id,
            target_siem=staged.target_siem,
            query_file=staged.query_file,
            last_window_start=window_start,
            last_window_end=window_end,
            outcome=result.outcome,
            matched_count=result.matched_count,
        )

        # Triage telemetry hits if events were retrieved
        triage_report = None
        triage_events = [event for event in result.events if not _is_explicit_lab_event(event)]
        lab_count = len(result.events) - len(triage_events)
        all_returned_events_are_lab = bool(result.events) and not triage_events
        lab_only_complete = (
            result.outcome == "hits_detected"
            and all_returned_events_are_lab
            and result.matched_count == len(result.events)
        )
        lab_only_unclassified = (
            result.outcome == "hits_detected"
            and all_returned_events_are_lab
            and not lab_only_complete
        )
        if lab_count:
            result.detail += (
                f" {lab_count} explicitly marked lab event(s) excluded from adversary triage."
            )
        if lab_only_complete:
            result.detail += (
                " All matched events are lab telemetry; no production finding was recorded."
            )
        elif lab_only_unclassified:
            result.detail += (
                f" The SIEM reported {result.matched_count} match(es) but returned "
                f"{len(result.events)} event(s); all returned events were lab marked and the "
                "remaining matches are unclassified. No production finding was recorded."
            )
        if result.outcome == "hits_detected" and triage_events:
            try:
                from hecate_runner.execution.normalizer import normalize_events
                from hecate_runner.execution.triage_agent import FindingTriageAgent

                hunt_path = find_hunt_path(self.workspace, staged.hunt_id)
                hypothesis = ""
                techniques: list[str] = []
                if hunt_path and hunt_path.exists():
                    fm, _, _ = parse_hunt_frontmatter(hunt_path.read_text(encoding="utf-8"))
                    hypothesis = str(fm.get("hypothesis") or fm.get("title") or "")
                    techniques = list(fm.get("techniques") or [])

                normalized = normalize_events(triage_events, staged.target_siem, staged.hunt_id)

                # Automatic endpoint-to-network fusion if enabled
                if getattr(self.settings, "auto_hunt_fusion_enabled", True):
                    try:
                        from hecate_runner.execution.fusion import EndpointNetworkFusionEngine

                        fusion_engine = EndpointNetworkFusionEngine(
                            gate=self.gate,
                            settings=self.settings,
                        )
                        normalized = fusion_engine.fuse_events(
                            events=normalized,
                            target_siem=staged.target_siem,
                            hunt_id=staged.hunt_id,
                            time_range_days=staged.time_range_days,
                        )
                    except Exception as exc:
                        log.warning(
                            "Endpoint-to-network fusion skipped for sweep %s (%s)",
                            staged.sweep_id,
                            exc,
                        )

                agent = FindingTriageAgent(settings=self.settings)
                triage_report = agent.triage(
                    hunt_id=staged.hunt_id,
                    sweep_id=staged.sweep_id,
                    target_siem=staged.target_siem,
                    events=normalized,
                    hypothesis=hypothesis,
                    techniques=techniques,
                )
                finding_id = self.store.record_finding(triage_report)
                triage_report.finding_id = finding_id
                result.triage_report = triage_report
            except Exception as exc:
                log.warning("Finding triage failed for sweep %s (%s)", staged.sweep_id, exc)

        # Execute autonomous pivots for confirmed or suspicious threat findings
        min_pivot_conf = getattr(self.settings, "auto_hunt_pivot_min_confidence", 0.70)
        should_pivot = (
            triage_report
            and getattr(self.settings, "auto_hunt_pivots_enabled", True)
            and (
                (
                    triage_report.verdict in ("true_positive", "suspicious")
                    and triage_report.confidence >= min_pivot_conf
                )
                or (
                    triage_report.recommended_action == "pivot"
                    and triage_report.confidence >= max(0.50, min_pivot_conf - 0.20)
                )
            )
        )
        if should_pivot and triage_report is not None:
            try:
                from hecate_runner.execution.pivot_engine import PivotExecutionEngine

                pivot_engine = PivotExecutionEngine(
                    gate=self.gate,
                    store=self.store,
                    settings=self.settings,
                )
                finding_id = (
                    triage_report.finding_id or f"FINDING-{staged.hunt_id}-{uuid.uuid4().hex[:6]}"
                )
                pivot_results = pivot_engine.execute_pivots(
                    finding_id=finding_id,
                    hunt_id=staged.hunt_id,
                    target_siem=staged.target_siem,
                    entities=triage_report.extracted_entities,
                    techniques=triage_report.technique_matches,
                    lookback_days=staged.time_range_days,
                )
                result.pivot_results = pivot_results
            except Exception as exc:
                log.warning("Pivot execution failed for sweep %s (%s)", staged.sweep_id, exc)

        # Record execution in hunt frontmatter and markdown body
        try:
            if not repeat_clean and not (lab_only_complete or lab_only_unclassified):
                recorded_events = triage_events if lab_count else result.events
                recorded_match_count = (
                    min(len(triage_events), result.matched_count)
                    if lab_count
                    else result.matched_count
                )
                if lab_count and recorded_match_count < result.matched_count:
                    unclassified_matches = max(
                        0, result.matched_count - recorded_match_count - lab_count
                    )
                    suffix = (
                        f" {unclassified_matches} match(es) were not returned and remain "
                        "unclassified."
                        if unclassified_matches
                        else " The other returned match(es) were lab marked."
                    )
                    result.detail += (
                        f" Only {recorded_match_count} returned non-lab event(s) were "
                        f"recorded.{suffix}"
                    )
                record_hunt_execution(
                    self.workspace,
                    staged.hunt_id,
                    outcome=result.outcome,
                    matched_count=recorded_match_count,
                    target=staged.target_siem,
                    detail=result.detail,
                    events=recorded_events,
                    triage_report=triage_report,
                    pivot_results=result.pivot_results,
                )
        except Exception as exc:
            log.warning("Could not record execution in hunt markdown (%s)", exc)

        # Notify via Slack if callback configured
        if self.notify_fn:
            if result.matched_count > 0 or self.settings.slack_notify_clean_sweeps:
                try:
                    from hecate_runner.slack_blocks import build_sweep_result_card

                    blocks = build_sweep_result_card(result)
                    self.notify_fn(blocks)
                except Exception as exc:
                    log.warning("Could not dispatch sweep result Slack card (%s)", exc)
            else:
                log.info(
                    "Skipping Slack sweep notification for clean run (%s matches) on %s",
                    result.matched_count,
                    staged.hunt_id,
                )

        return result

    def reject_sweep(
        self,
        sweep_id_or_hunt_id: str,
        reason: str = "Rejected by analyst",
        actor: str = "analyst",
    ) -> StagedSweep | None:
        """Reject and cancel a staged sweep."""
        staged = self.store.get_staged_sweep(sweep_id_or_hunt_id)
        if not staged:
            return None

        self.store.mark_sweep_status(
            staged.sweep_id,
            status="rejected",
            actor=actor,
            reason=reason,
        )
        staged.status = "rejected"
        staged.rejection_reason = reason
        log.info("Rejected sweep %s for %s (%s)", staged.sweep_id, staged.hunt_id, reason)
        return staged

    def run_scheduled_sweeps(
        self,
        *,
        force: bool = False,
    ) -> list[SafeExecutionResult | StagedSweep]:
        """Discover eligible active hunts, stage sweeps, and execute or request approval.

        If `auto_hunt_approval_required` is True:
            Stages eligible sweeps and dispatches Slack HITL approval cards.
        If `auto_hunt_approval_required` is False:
            Stages eligible sweeps and executes them autonomously via the safe gate.
        """
        if not self.settings.auto_hunt_execution_enabled:
            log.info("Auto hunt execution is disabled; skipping scheduled sweeps.")
            return []

        staged = list(self.stage_sweeps(force=force))
        if self.settings.auto_hunt_approval_required:
            if not staged:
                log.debug("No eligible active hunts found for scheduled sweep.")
                return []
            log.info(
                "Staged %d sweeps awaiting analyst approval (HITL enabled).",
                len(staged),
            )
            return list(staged)

        # When approval is not required, autonomously execute newly staged sweeps
        # as well as any remaining pending_approval sweeps for this provider.
        pending = [
            s
            for s in self.store.list_staged_sweeps(status="pending_approval")
            if s.target_siem == self.provider.name
        ]
        to_execute = list({s.sweep_id: s for s in [*staged, *pending]}.values())
        if not to_execute:
            log.debug("No eligible active hunts found for scheduled sweep.")
            return []

        results: list[SafeExecutionResult | StagedSweep] = []
        for s in to_execute:
            log.info("Autonomously executing scheduled sweep %s for %s...", s.sweep_id, s.hunt_id)
            res = self.execute_sweep(s.sweep_id, approver="daemon")
            results.append(res)
        return results
