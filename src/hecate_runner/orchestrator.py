"""Main orchestrator loop.

One run == one cycle: pick up CTI, call hecate, write a draft. Composable so
tests can drive it with fakes and so a future long-running loop could reuse
the same ``run_once`` primitive.
"""

from __future__ import annotations

import functools
import logging
import os
import re
import shutil
from collections import Counter
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from hecate_agent.core.grounding import (
    TechniqueFact,
)
from hecate_agent.core.hunt_ids import hunt_id_lock, next_hunt_id

from hecate_runner.config import Settings
from hecate_runner.context_metrics import log_payload_metrics
from hecate_runner.cti import CTIItem, CTIProvider, get_provider
from hecate_runner.dead_letter import clear_retry
from hecate_runner.estate_scope import EstateScopeFilter
from hecate_runner.github_publisher import enqueue_hunt, sync_outbox
from hecate_runner.hecate_client import HecateClient, HecateError, is_llm_upstream_error
from hecate_runner.hunt_writer import (
    DraftHuntRequest,
    write_draft,
)
from hecate_runner.indicator_sweep import (
    build_indicator_sweep,
    parse_indicator_inventory,
    vt_behavior_pivot,
)
from hecate_runner.integration_checks import (
    cached_llm_health_failure,
    find_missing_llm_credentials,
)
from hecate_runner.integration_health import record_health
from hecate_runner.metrics import CycleMetrics, MetricsStore
from hecate_runner.misp_publisher import enqueue_misp_hunt, sync_misp_outbox
from hecate_runner.notifications import notify_draft_created
from hecate_runner.orchestrator_derivations import (
    _MAX_SKIPS_PER_CYCLE,
    _NO_OBSERVABLES,
    _RULE_IOC_RE,
    _fill_empty_source_slot,
    _indicator_only_source,
    _merge_indicator_record,
    attributed_actor,
    derive_data_sources,
    derive_research_topic,
    enrichment_trail_lines,
    has_narrative,
    is_actionable,
    merge_techniques,
    platform_consistent_data_sources,
    platforms_named_in,
    substantive_observables,
)
from hecate_runner.orchestrator_derivations import (
    platforms_evidenced_in as platforms_evidenced_in,
)
from hecate_runner.orchestrator_derivations import (
    research_tradecraft_text as research_tradecraft_text,
)
from hecate_runner.orchestrator_grounding import OrchestratorGroundingMixin
from hecate_runner.orchestrator_intake import OrchestratorIntakeMixin
from hecate_runner.orchestrator_publishing import OrchestratorPublishingMixin
from hecate_runner.orchestrator_rules import OrchestratorRulesMixin
from hecate_runner.orchestrator_ttp import resolve_ttps
from hecate_runner.orchestrator_validation import (
    run_bas_validation,
    run_purple_team_validation,
)
from hecate_runner.parked_store import park, prune_parked
from hecate_runner.state import OrchestratorState, seconds_until_next_utc_day
from hecate_runner.trail import CycleTrail, clip, listing

log = logging.getLogger(__name__)

__all__ = [
    "_MAX_SKIPS_PER_CYCLE",
    "_NO_OBSERVABLES",
    "_RULE_IOC_RE",
    "HecateClient",
    "Orchestrator",
    "RunResult",
    "_fill_empty_source_slot",
    "_indicator_only_source",
    "_merge_indicator_record",
    "attributed_actor",
    "build_default_orchestrator",
    "build_orchestrator_for_item",
    "derive_data_sources",
    "derive_research_topic",
    "enqueue_hunt",
    "enqueue_misp_hunt",
    "get_provider",
    "has_narrative",
    "is_actionable",
    "merge_techniques",
    "park",
    "platform_consistent_data_sources",
    "platforms_evidenced_in",
    "platforms_named_in",
    "research_tradecraft_text",
    "substantive_observables",
    "sync_misp_outbox",
    "sync_outbox",
]


@dataclass
class RunResult:
    """Structured outcome of one orchestrator cycle."""

    outcome: str
    detail: str = ""
    hunt_id: str | None = None
    draft_path: Path | None = None
    research_id: str | None = None
    parked_count: int = 0
    cooldown_remaining_sec: float | None = None

    @property
    def ok(self) -> bool:
        return self.outcome in {
            "draft_created",
            "incremental_enrichment",
            "correlation_noop",
            "dry_run",
            "no_cti",
            "no_actionable_cti",
            "quota_reached",
            "sweep_quota_reached",
            "spacing_cooldown",
            "research_quota_reached",
            "parked_after_research",
            "parked_after_hypothesis",
            "parked_no_techniques",
            "parked_out_of_scope",
            "dead_letter",
        }


class Orchestrator(
    OrchestratorIntakeMixin,
    OrchestratorGroundingMixin,
    OrchestratorRulesMixin,
    OrchestratorPublishingMixin,
):
    """Coordinates threat intelligence intake, analysis, research, and Sigma draft generation.

    Decomposed into stage mixins:
    - OrchestratorIntakeMixin: item acquisition, cursor advance, dead-letter retries
    - OrchestratorGroundingMixin: primary source extraction, platform scope, claim audits
    - OrchestratorRulesMixin: multi-pass Sigma rule synthesis, review gaps, query deployment
    - OrchestratorPublishingMixin: GitHub/MISP synchronization and notifications
    """

    def __init__(
        self,
        settings: Settings,
        hecate: HecateClient,
        cti_provider: CTIProvider,
        notify: Callable[[RunResult], None] | None = None,
    ):
        self.settings = settings
        self.hecate = hecate
        self.cti = cti_provider
        # Replaced at the start of every cycle; this one only serves callers
        # that use a stage method directly (tests, `_resolve_ttps`).
        self.trail = CycleTrail()
        self.metrics = CycleMetrics(self.trail.cycle_id)
        # Techniques `_resolve_ttps` dropped for contradicting the hunt's
        # platform, so the later drop step does not call them unknown IDs.
        self._platform_dropped: set[str] = set()
        # This cycle's techniques whose names the intel's wording uses, and
        # the model picks dropped for having no source at all ("ID Name").
        # Both are read back when the grounding section is rendered.
        self._wording_matched: list[str] = []
        #: Supporting passage per technique (hecate_agent.core.technique_evidence
        #: TechniqueEvidence dicts), including techniques dropped as capability-only.
        self._technique_evidence: list[dict[str, str]] = []
        self._unevidenced_dropped: list[str] = []
        #: ClaimFinding dicts from the claim audit (hecate_agent.core.claim_audit).
        self._claim_audit: list[dict[str, str]] = []
        self._claim_evidence: list[dict[str, str]] = []
        # hecate_agent.core.source_evidence.SourceEvidence and the feed's
        # indicators typed against it (IndicatorRecord); reset every cycle.
        self._source_evidence: Any = None
        self._indicator_records: list[Any] = []
        #: The source's detection guidance (hecate_agent.core.detection_guidance
        #: GuidanceItem dicts): cited, routed, and fed to Sigma drafting.
        self._detection_guidance: list[dict[str, Any]] = []
        #: Platforms the specimen's evidence shows (platform_evidence), and the markers.
        self._specimen: list[str] = []
        self._platform_evidence: dict[str, Any] = {}
        #: The cycle's research grounding: "", "independent" or "source-only".
        self._research_grounding = ""
        self._research_grounding_label = ""
        self._enriched_context: str = ""
        self._enrichment_citations: list[dict[str, str]] = []
        self._reserved_quota_kind: str = ""
        self._state_file_backed: bool = False
        self._vt_pivot_techniques: list[str] = []
        self._vt_pivot_observables: list[str] = []
        self._vt_pivot_context: str = ""
        # Defaults to a no-op so tests and callers that don't care about
        # notifications don't have to pass one.
        self.notify = notify or (lambda result: None)

    # --- Public API --------------------------------------------------------

    def run_once(self, *, dry_run: bool = False) -> RunResult:
        """Execute one cycle. Never raises; always returns a RunResult."""
        log.info("=== Orchestrator cycle starting (dry_run=%s) ===", dry_run)
        state = OrchestratorState.load(self.settings.state_file)
        self.trail = CycleTrail()
        self.metrics = CycleMetrics(self.trail.cycle_id)
        self._reset_llm_call_log()
        result = RunResult(outcome="error", detail="cycle did not complete")
        self.trail.step(
            "start",
            "cycle %s%s; drafts today %d/%d, sweeps today %d/%d, research runs today %d/%d",
            self.trail.cycle_id,
            " (dry run)" if dry_run else "",
            state.drafts_today,
            self.settings.max_drafts_per_day,
            state.sweeps_today,
            self.settings.max_indicator_sweeps_per_day,
            state.research_runs_today,
            self.settings.max_research_runs_per_day,
        )

        if self.settings.parked_max_age_days > 0:
            prune_parked(self.settings.cti_queue_dir_resolved, self.settings.parked_max_age_days)
        self._state_file_backed = True
        try:
            result = self._run_body(state, dry_run=dry_run)

            def _record_completion(s: OrchestratorState) -> None:
                s.mark_run(success=result.ok)
                if result.outcome == "draft_created":
                    now_iso = datetime.now(UTC).isoformat()
                    if self._reserved_quota_kind == "sweep":
                        s.last_sweep_iso = now_iso
                    else:
                        s.last_draft_iso = now_iso

            self._mutate_state(state, _record_completion)
            if result.outcome == "draft_created":
                self._reserved_quota_kind = "settled"
            self.trail.step(
                "done",
                "%s%s%s in %.0fs",
                result.outcome,
                f" -> {result.hunt_id}" if result.hunt_id else "",
                f" ({clip(result.detail, 90)})" if result.detail else "",
                self.trail.elapsed,
            )
            return result
        except Exception as exc:  # top-level guard
            log.exception("Cycle failed unexpectedly: %s", exc)
            if self._reserved_quota_kind in ("draft", "sweep"):
                self._refund_reserved_slot(state)
            elif self._reserved_quota_kind == "":
                # Mocked _run_body stage tests may mutate memory state directly.
                state.refund_draft()
                self._reserved_quota_kind = ""
            self._mutate_state(state, lambda s: s.mark_run(success=False))
            self.trail.step("done", "error after %.0fs: %s", self.trail.elapsed, clip(str(exc)))
            result = RunResult(outcome="error", detail=str(exc))
            return result
        finally:
            self._state_file_backed = False
            try:
                MetricsStore(self.settings.metrics_file).append(
                    self.metrics.to_record(
                        outcome=result.outcome,
                        hunt_id=result.hunt_id,
                        research_id=result.research_id,
                    )
                )
            except Exception as exc:  # telemetry must not change a cycle result
                log.warning("Could not persist stage metrics (%s)", exc)
            log.info("=== Orchestrator cycle complete ===")

    def _reset_llm_call_log(self) -> None:
        """Clear the shared agent LLM-call log so this cycle's monitor sees only its own calls."""
        try:
            target = self.settings.llm_calls_file
            if target.exists():
                target.write_text("", encoding="utf-8")
        except OSError as exc:  # the log is for watching; a cycle runs without it
            log.debug("Could not reset %s: %s", self.settings.llm_calls_file, exc)

    def _run_purple_team_validation(
        self,
        req: DraftHuntRequest,
        rules: list[dict[str, Any]],
        out_dir: Path,
        item: CTIItem,
    ) -> None:
        run_purple_team_validation(self, req, rules, out_dir, item)

    def _run_bas_validation(
        self,
        req: DraftHuntRequest,
        rules: list[dict[str, Any]],
        out_dir: Path,
        item: CTIItem,
    ) -> None:
        run_bas_validation(self, req, rules, out_dir, item)

    def _resolve_ttps(
        self,
        techniques: list[str],
        scope_text: str = "",
        facts: dict[str, TechniqueFact] | None = None,
        protected: list[str] | None = None,
        asserted: list[str] | None = None,
        intel_text: str = "",
        specimen: list[str] | None = None,
    ) -> tuple[list[str], list[str]]:
        return resolve_ttps(
            self,
            techniques,
            scope_text=scope_text,
            facts=facts,
            protected=protected,
            asserted=asserted,
            intel_text=intel_text,
            specimen=specimen,
        )

    def _reset_cycle_context(self) -> None:
        """Reset primary-source and intelligence evidence state for a new cycle."""
        self._source_evidence = None
        self._enriched_context = ""
        self._enrichment_citations = []
        self._indicator_records = []
        self._detection_guidance = []
        self._specimen = []
        self._platform_evidence = {}
        self._research_grounding = ""
        self._research_grounding_label = ""
        self._technique_evidence = []
        self._claim_audit = []
        self._claim_evidence = []
        self._reserved_quota_kind = ""
        self._vt_pivot_techniques = []
        self._vt_pivot_observables = []
        self._vt_pivot_context = ""
        self._created_research_path: Path | None = None
        self._sigma_upstream_error: str | None = None

    def _rollback_incomplete_research(self) -> None:
        """Delete a research file freshly created in this cycle when the cycle aborts on an LLM failure."""
        created = getattr(self, "_created_research_path", None)
        if created is not None:
            created.unlink(missing_ok=True)
            self._created_research_path = None

    def _record_llm_unhealthy(self, detail: str) -> None:
        """Persist bounded LLM integration failure so subsequent cycles back off until recovered."""
        try:
            record_health(
                self.settings.hecate_workspace,
                "llm",
                False,
                detail[:160],
                enabled=True,
            )
        except OSError as exc:
            log.debug("Could not persist LLM health failure: %s", exc)

    def _check_llm_preflight(self, parked_count: int, *, dry_run: bool) -> RunResult | None:
        """Abort before consuming quotas or creating drafts when LLM auth/health is known broken."""
        if dry_run:
            return None
        reason = find_missing_llm_credentials(self.settings) or cached_llm_health_failure(
            self.settings
        )
        if not reason:
            return None
        log.warning("Skipping cycle before drafting/research because LLM is unhealthy: %s", reason)
        self.trail.step("llm", "preflight blocked cycle (%s); CTI stays queued", clip(reason, 120))
        return RunResult(
            outcome="llm_unhealthy",
            detail=reason,
            parked_count=parked_count,
        )

    @staticmethod
    def _is_indicator_sweep_item(item: CTIItem) -> bool:
        """Return True when *item* routes to the fast indicator-sweep track."""
        return item.metadata.get("processing_track") != "deep" and (
            bool(parse_indicator_inventory(item.content))
            if not has_narrative(item.content)
            else False
        )

    def _mutate_state(self, state: OrchestratorState, fn: Any) -> Any:
        """Apply *fn* under the workspace state lock when backed by a persistent state file."""
        if not self._state_file_backed:
            return fn(state)
        with OrchestratorState.mutate(self.settings.state_file) as fresh:
            outcome = fn(fresh)
        state.sync_from(fresh)
        return outcome

    def _refund_reserved_slot(self, state: OrchestratorState) -> None:
        """Refund whichever quota slot (draft or indicator sweep) was reserved."""
        kind = self._reserved_quota_kind
        if kind == "sweep":
            self._mutate_state(state, lambda s: s.refund_sweep())
        elif kind == "draft":
            self._mutate_state(state, lambda s: s.refund_draft())
        elif kind == "":
            # Direct stage calls bypass _run_body and mutate *state* in memory only.
            state.refund_draft()
        self._reserved_quota_kind = ""

    def _try_campaign_correlation(
        self,
        item: CTIItem,
        *,
        state: OrchestratorState,
        parked_count: int,
        dry_run: bool,
    ) -> RunResult | None:
        """Check for correlation with existing hunts and perform incremental enrichment if found."""
        if not self.settings.campaign_clustering_enabled:
            return None

        from hecate_runner.correlation import IncrementalEnricher, ThreatEntityCorrelator

        correlator = ThreatEntityCorrelator(self.settings.hunts_root)
        match = correlator.correlate(item, threshold=self.settings.correlation_confidence_threshold)
        if match is None:
            return None

        if dry_run:
            return RunResult(
                outcome="dry_run",
                hunt_id=match.hunt_id,
                draft_path=match.hunt_path,
                detail=f"Would enrich {match.hunt_id} via {match.match_type}",
                parked_count=parked_count,
            )
        log.info(
            "Correlated CTI item from %s with existing hunt %s via %s (%s, confidence %.2f)",
            item.source,
            match.hunt_id,
            match.match_type,
            ", ".join(match.matched_entities),
            match.confidence,
        )
        self.trail.step(
            "correlation",
            "matched %s via %s (%s, confidence %.2f); performing incremental enrichment",
            match.hunt_id,
            match.match_type,
            ", ".join(match.matched_entities),
            match.confidence,
        )
        enrichment = IncrementalEnricher.enrich(item, match, self.settings.hecate_workspace)
        if enrichment.changed:
            self.trail.step(
                "enrichment",
                "enriched %s: +%d indicator(s), +%d technique(s)",
                match.hunt_id,
                enrichment.new_indicators_count,
                len(enrichment.added_techniques),
            )
        else:
            self.trail.step(
                "enrichment",
                "correlated %s with no net-new indicators/techniques; skipped rewrite",
                match.hunt_id,
            )
        clear_retry(self.settings.cti_queue_dir_resolved, item)
        self._advance_past(item)
        result = RunResult(
            outcome=("incremental_enrichment" if enrichment.changed else "correlation_noop"),
            hunt_id=match.hunt_id,
            draft_path=match.hunt_path,
            detail=enrichment.details,
            parked_count=parked_count,
        )
        if enrichment.changed:
            if enrichment.material_for_public_promote:
                self._publish_github(match.hunt_id)
                self._notify_cycle(result)
            self._publish_misp(match.hunt_id)
        return result

    def _check_quotas_and_spacing(
        self,
        item: CTIItem,
        *,
        state: OrchestratorState,
        parked_count: int,
        dry_run: bool,
    ) -> RunResult | None:
        """Enforce spacing cooldown between hunts and atomically reserve a draft or sweep slot."""
        is_sweep = self._is_indicator_sweep_item(item)
        if is_sweep:
            effective_spacing = self.settings.min_hours_between_sweeps
            quota_limit = self.settings.max_indicator_sweeps_per_day
            quota_kind = "sweep"
            track = "indicator sweep"
        else:
            effective_spacing = self.settings.min_hours_between_drafts
            quota_limit = self.settings.max_drafts_per_day
            quota_kind = "draft"
            track = "narrative research"

        def _try_reserve(s: OrchestratorState) -> tuple[str, float, float, int]:
            if not dry_run and quota_limit < 900000:
                spaced, elapsed = (
                    s.check_sweep_spacing(effective_spacing)
                    if is_sweep
                    else s.check_spacing(effective_spacing)
                )
                if not spaced:
                    rem = max(0.0, (effective_spacing - elapsed) * 3600.0)
                    return "spacing", elapsed, rem, s.drafts_today
            reserved = (
                s.check_and_reserve_sweep(quota_limit)
                if is_sweep
                else s.check_and_reserve_draft(quota_limit)
            )
            if not reserved:
                used = s.sweeps_today if is_sweep else s.drafts_today
                return "quota", float(used), 0.0, s.drafts_today
            if dry_run:
                if is_sweep:
                    s.refund_sweep()
                else:
                    s.refund_draft()
                return "dry_run", 0.0, 0.0, s.drafts_today
            used = s.sweeps_today if is_sweep else s.drafts_today
            return "reserved", float(used), 0.0, s.drafts_today

        status, metric_val, remaining_sec, drafts_snapshot = self._mutate_state(state, _try_reserve)

        if status == "spacing":
            elapsed = metric_val
            if is_sweep:
                today = datetime.now(UTC).strftime("%Y-%m-%d")
                effective_drafts = 0 if (state.date and state.date != today) else drafts_snapshot
                if effective_drafts < self.settings.max_drafts_per_day:
                    defer = getattr(self.cti, "defer", None)
                    if callable(defer):
                        defer(item, cooldown_sec=min(86400.0, max(60.0, remaining_sec)))
            log.info(
                "Spacing cooldown active for %s: last %s was %.1fh ago (min spacing: %.1fh). Leaving CTI in queue.",
                track,
                quota_kind,
                elapsed,
                effective_spacing,
            )
            self.trail.step(
                "quota",
                "spacing cooldown (%s): last %s was %.1fh ago (needs %.1fh); item stays queued",
                track,
                quota_kind,
                elapsed,
                effective_spacing,
            )
            return RunResult(
                outcome="spacing_cooldown",
                detail=f"{elapsed:.1f}h/{effective_spacing:.1f}h",
                cooldown_remaining_sec=remaining_sec,
                parked_count=parked_count,
            )

        if status == "quota":
            used = int(metric_val)
            if is_sweep:
                # Defer sweep-only feeds until UTC midnight when behavioral draft
                # budget remains so raw hash queues do not starve narrative CTI.
                if drafts_snapshot < self.settings.max_drafts_per_day:
                    defer = getattr(self.cti, "defer", None)
                    if callable(defer):
                        defer(
                            item,
                            cooldown_sec=min(86400.0, max(300.0, seconds_until_next_utc_day())),
                        )
                log.warning(
                    "Daily indicator sweep quota reached (%d/%d). Deferring sweep item.",
                    used,
                    quota_limit,
                )
                self.trail.step(
                    "quota",
                    "daily indicator sweep quota full (%d/%d); sweep deferred",
                    used,
                    quota_limit,
                )
                return RunResult(
                    outcome="sweep_quota_reached",
                    detail=f"{used}/{quota_limit}",
                    parked_count=parked_count,
                )
            log.warning(
                "Daily draft quota reached (%d). Leaving CTI in queue for next cycle.",
                quota_limit,
            )
            self.trail.step("quota", "daily draft quota full; item stays queued")
            return RunResult(
                outcome="quota_reached",
                detail=f"{used}/{quota_limit}",
            )

        if status == "dry_run":
            log.info("[dry-run] Would call hecate and write a draft; leaving CTI in queue.")
            return RunResult(
                outcome="dry_run", detail=item.content[:100], parked_count=parked_count
            )

        self._reserved_quota_kind = quota_kind
        used_count = int(metric_val)
        self.trail.step(
            "quota",
            "%s slot %d/%d reserved",
            quota_kind,
            used_count,
            quota_limit,
        )
        return None

    def _execute_enrichment_phase(
        self,
        item: CTIItem,
        *,
        state: OrchestratorState,
        parked_count: int,
    ) -> tuple[str, str, bool, dict[str, int], RunResult | None]:
        """Aggregate primary source artifacts, OSINT enrichment, catalog lookups, and VT graph."""
        try:
            from hecate_runner.notifications import notify_threat_intake

            notify_threat_intake(self.settings, item)
        except Exception as exc:
            log.warning("Threat-intake Slack notification failed (%s)", exc)

        source_is_indicator_only = _indicator_only_source(item)
        intel_has_narrative = not source_is_indicator_only and (
            item.metadata.get("processing_track") == "deep" or has_narrative(item.content)
        )
        if not intel_has_narrative:
            log.info(
                "CTI item has no behavior evidence (indicator/sample metadata); disabling web search and "
                "constraining the hypothesis to indicator presence for this cycle."
            )

        sweep_inventory = {} if intel_has_narrative else parse_indicator_inventory(item.content)
        if sweep_inventory:
            route = (
                "indicator dump -> deterministic sweep hypothesis (no research or hypothesis LLM)"
            )
        elif not self.settings.research_enabled:
            route = "research disabled -> hypothesis from primary CTI, without research context"
        elif intel_has_narrative:
            route = "narrative -> research with web search -> hypothesis"
        else:
            route = "no narrative -> research without web search -> indicator-only hypothesis"
        self.trail.step("route", "%s", route)

        skip_research_quota = bool(item.metadata.get("reference_only")) or item.metadata.get(
            "evidence_profile"
        ) in {"vulnerability_template"}
        if (
            not sweep_inventory
            and self.settings.research_enabled
            and intel_has_narrative
            and not skip_research_quota
            and not self._mutate_state(
                state,
                lambda s: s.check_and_reserve_research(
                    self.settings.max_research_runs_per_day,
                    max_attempts=self.settings.max_research_attempts_per_day,
                ),
            )
        ):
            log.warning(
                "Daily research quota reached (%d). Leaving CTI in queue for next cycle.",
                self.settings.max_research_runs_per_day,
            )
            self._refund_reserved_slot(state)
            return (
                "",
                "",
                intel_has_narrative,
                sweep_inventory,
                RunResult(
                    outcome="research_quota_reached",
                    detail=f"{state.research_runs_today}/{self.settings.max_research_runs_per_day}",
                    parked_count=parked_count,
                ),
            )

        if source_is_indicator_only:
            self.trail.step(
                "source",
                "provider marks this as sample/indicator metadata; using the feed record only",
            )
        else:
            self._gather_source_evidence(item)
            self._demote_tooling_artifacts(item)
        source_block = (
            self._source_evidence.summary_block()
            if self._source_evidence is not None and self._source_evidence.artifacts
            else ""
        )

        from hecate_agent.api import extract_indicators, generate_enrichment_summary

        log.info(
            "Extracting sample indicators without secondary OSINT lookups."
            if source_is_indicator_only
            else "Enriching CTI observables via OSINT sources..."
        )
        norm: dict[str, list[str]] = {}
        total_obs = 0
        try:
            indicators = (
                {} if item.metadata.get("reference_only") else extract_indicators(item.content)
            )
            ips_count = len(indicators.get("ips", []))
            hashes_count = len(indicators.get("hashes", []))
            domains_count = len(indicators.get("domains", []))
            cves_count = len(indicators.get("cves", []))
            urls_count = len(indicators.get("urls", []))
            total_obs = ips_count + hashes_count + domains_count + cves_count + urls_count
            if total_obs:
                obs_detail = []
                if ips_count:
                    obs_detail.append(f"{ips_count} ip")
                if hashes_count:
                    obs_detail.append(f"{hashes_count} hash")
                if domains_count:
                    obs_detail.append(f"{domains_count} domain")
                if urls_count:
                    obs_detail.append(f"{urls_count} url")
                if cves_count:
                    obs_detail.append(f"{cves_count} cve")
                if source_is_indicator_only:
                    self.trail.step(
                        "enrichment",
                        "%d indicator(s) (%s) extracted from sample metadata; secondary OSINT lookup skipped",
                        total_obs,
                        ", ".join(obs_detail),
                    )
                else:
                    self.trail.step(
                        "enrichment",
                        "%d observable(s) (%s) sent to OSINT lookup",
                        total_obs,
                        ", ".join(obs_detail),
                    )
                item_inds = item.metadata.setdefault("indicators", {})
                norm = {
                    "ipv4": indicators.get("ips", []),
                    "domain": indicators.get("domains", []),
                    "url": indicators.get("urls", []),
                }
                for h in indicators.get("hashes", []):
                    htype = "sha256" if len(h) == 64 else ("sha1" if len(h) == 40 else "md5")
                    norm.setdefault(htype, []).append(h)
                for k, vs in norm.items():
                    item_inds.setdefault(k, [])
                    for v in vs:
                        if v not in item_inds[k]:
                            item_inds[k].append(v)
                if indicators.get("cves"):
                    item_inds.setdefault("cve", [])
                    for cve in indicators["cves"]:
                        if cve not in item_inds["cve"]:
                            item_inds["cve"].append(cve)

                from hecate_agent.core.provenance import records_from_cti

                cti_records = records_from_cti(norm)
                for rec in cti_records:
                    _merge_indicator_record(self._indicator_records, rec)
            else:
                self.trail.step("enrichment", "no observable IPs/hashes/domains in source")
        except Exception as exc:
            log.warning("Indicator extraction failed before enrichment: %s", exc)

        enrichment_stats: dict[str, dict[str, int]] = {}
        enrichment_citations: list[dict[str, str]] = []
        self._enriched_context = (
            ""
            if source_is_indicator_only or item.metadata.get("reference_only")
            else generate_enrichment_summary(item.content, enrichment_stats, enrichment_citations)
        )
        self._enrichment_citations = enrichment_citations
        for service, line in enrichment_trail_lines(enrichment_stats):
            self.trail.step(
                "enrichment",
                "%s: %s",
                service,
                line,
                data={
                    "kind": "enrichment",
                    "service": service,
                    "summary": line,
                    **enrichment_stats[service],
                },
            )

        if self.settings.catalog_enrichment_enabled and not item.metadata.get("reference_only"):
            import json
            from concurrent.futures import ThreadPoolExecutor, as_completed

            from hecate_runner import cti
            from hecate_runner.cti.catalogs import CatalogProvider
            from hecate_runner.integration_health import record_health

            enabled = (
                self.settings.cti_multi_provider_names
                if self.settings.cti_provider == "multi"
                else [self.settings.cti_provider]
            )
            catalogs = [name for name in ("lolbas", "loldrivers", "gtfobins") if name in enabled]

            def _catalog_enrich(catalog: str) -> tuple[str, list[Any] | None, str | None]:
                provider = cti.get_provider(catalog, settings=self.settings)
                if not isinstance(provider, CatalogProvider):
                    return catalog, None, None
                try:
                    return catalog, provider.enrich(item.content) or [], None
                except Exception as exc:
                    record_health(
                        self.settings.hecate_workspace,
                        catalog,
                        False,
                        "catalog enrichment fetch/schema failure",
                    )
                    return catalog, None, type(exc).__name__
                finally:
                    provider.close()

            if catalogs:
                with ThreadPoolExecutor(max_workers=min(3, len(catalogs))) as pool:
                    futures = [pool.submit(_catalog_enrich, name) for name in catalogs]
                    for fut in as_completed(futures):
                        catalog, matches, err = fut.result()
                        if err:
                            log.warning("Catalog enrichment %s unavailable: %s", catalog, err)
                            continue
                        if matches:
                            self._enriched_context += (
                                "\nSecondary capability reference (not incident evidence):\n"
                                + json.dumps(matches, default=str)
                            )
                            self.trail.step(
                                "enrichment",
                                "%s: %d documented capability reference(s)",
                                catalog,
                                len(matches),
                            )

        # VirusTotal v3 Behavioral Graph expansion
        vt_behavior_blocks: list[str] = []
        if (
            self.settings.vt_behavior_enrichment
            and (self.settings.vt_api_key or os.environ.get("VT_API_KEY"))
            and total_obs
        ):
            try:
                from concurrent.futures import ThreadPoolExecutor, as_completed

                from hecate_agent.api import extract_vt_behavior_graph

                candidate_hashes = (
                    norm.get("sha256", []) + norm.get("md5", []) + norm.get("sha1", [])
                )[:2]

                def _vt_graph(chash: str) -> tuple[str, dict[str, Any] | None]:
                    return chash, extract_vt_behavior_graph(chash)

                graphs: list[tuple[str, dict[str, Any]]] = []
                if candidate_hashes:
                    with ThreadPoolExecutor(max_workers=min(2, len(candidate_hashes))) as pool:
                        graph_futures = [pool.submit(_vt_graph, ch) for ch in candidate_hashes]
                        for graph_future in as_completed(graph_futures):
                            chash, bg = graph_future.result()
                            if bg:
                                graphs.append((chash, bg))

                order = {h: i for i, h in enumerate(candidate_hashes)}
                graphs.sort(key=lambda pair: order.get(pair[0], 0))

                for chash, bg in graphs:
                    techs = [t["id"] for t in bg.get("mitre_techniques", [])]
                    c2_ips = bg.get("contacted_ips", [])
                    c2_domains = bg.get("contacted_domains", [])
                    tags = bg.get("tags", [])
                    dropped = bg.get("dropped_files", [])

                    if techs or c2_ips or c2_domains or tags:
                        self.trail.step(
                            "enrichment",
                            "VT behavior graph (%s...): %d technique(s), %d C2 IP(s), %d domain(s), %d tag(s)",
                            chash[:10],
                            len(techs),
                            len(c2_ips),
                            len(c2_domains),
                            len(tags),
                        )
                        item.metadata.setdefault("vt_behavior_graphs", []).append(
                            {"sample_hash": chash, "graph": bg}
                        )

                        bg_lines = [f"#### 🧬 VirusTotal Behavioral Graph ({chash[:12]}...)"]
                        if techs:
                            bg_lines.append(
                                f"- **Sandbox ATT&CK labels (context only):** {', '.join(techs[:6])}"
                            )
                        if tags:
                            bg_lines.append(f"- **Capability Tags:** {', '.join(tags[:6])}")
                        if c2_ips:
                            bg_lines.append(
                                f"- **Sandbox-contacted addresses (unverified role):** {', '.join(c2_ips[:5])}"
                            )
                        if c2_domains:
                            bg_lines.append(
                                f"- **Resolved Hostnames:** {', '.join(c2_domains[:5])}"
                            )
                        if dropped:
                            bg_lines.append(
                                f"- **Dropped Artifacts:** {', '.join(Path(p).name for p in dropped[:4])}"
                            )
                        vt_behavior_blocks.append("\n".join(bg_lines))
            except Exception as exc:
                log.debug("VT behavior graph extraction omitted (%s)", exc)

        if vt_behavior_blocks:
            vt_section = "\n\n### 🧬 VirusTotal Sandbox Execution Graph\n" + "\n\n".join(
                vt_behavior_blocks
            )
            self._enriched_context = (
                (self._enriched_context + vt_section) if self._enriched_context else vt_section
            )

        primary_intel_context = (
            f"{item.content}\n\n{source_block}" if source_block else item.content
        )
        research_context = primary_intel_context
        if self._enriched_context:
            research_context += (
                "\n\nSECONDARY OSINT ENRICHMENT (context lead only; not source evidence):\n"
                + self._enriched_context
            )

        return (
            primary_intel_context,
            research_context,
            intel_has_narrative,
            sweep_inventory,
            None,
        )

    def _research_depth_for_cycle(self, *, activation_gated: bool = False) -> str:
        """Prefer basic for activation-gated drafts; otherwise use configured depth."""
        if activation_gated:
            return "basic"
        return str(self.settings.research_depth)

    def _execute_research_phase(
        self,
        item: CTIItem,
        *,
        research_context: str,
        intel_has_narrative: bool,
        sweep_inventory: dict[str, int],
        state: OrchestratorState,
        parked_count: int,
        activation_gated: bool = False,
    ) -> tuple[str | None, list[str], RunResult | None]:
        """Perform contextual background research or reuse recent matching analysis."""
        research_id: str | None = None
        related_hunts: list[str] = []
        if sweep_inventory:
            log.info("CTI is a parseable indicator dump; skipping research context.")
            return None, [], None

        if not self.settings.research_enabled:
            return None, [], None

        # Reference-only templates were already parked at triage when enabled;
        # if triage is off, still skip the expensive research LLM — drafts can
        # proceed without burning a research quota slot on non-behavioral sources.
        if item.metadata.get("reference_only") or item.metadata.get("evidence_profile") in {
            "vulnerability_template",
        }:
            log.info(
                "Skipping research for reference-only/%s item from %s",
                item.metadata.get("evidence_profile") or "reference",
                item.source,
            )
            self.trail.step(
                "research",
                "skipped: reference-only/capability template (no adversary-behavior research)",
            )
            return None, [], None

        research_depth = self._research_depth_for_cycle(activation_gated=activation_gated)
        topic, technique = derive_research_topic(item.content, title=item.title or None)
        self.trail.step(
            "research",
            'starting: topic "%s"%s; depth %s; web search %s; source text %d chars',
            clip(topic, 80),
            f", technique {technique}" if technique else "",
            research_depth,
            "on" if intel_has_narrative else "off",
            len(research_context),
        )
        research_started = self.trail.elapsed

        reused_doc = None
        describes_behavior = True
        if self.settings.research_reuse_enabled:
            try:
                from hecate_agent.core.research_manager import ResearchManager

                manager = ResearchManager(self.hecate.workspace / "research")
                reused_doc = manager.find_recent_match(
                    topic=topic,
                    technique_id=technique,
                    max_age_days=self.settings.research_reuse_max_age_days,
                )
            except Exception as exc:
                log.debug("Research reuse lookup failed: %s", exc)

        if reused_doc and reused_doc.get("research_id"):
            research_id = reused_doc["research_id"]
            fm = reused_doc.get("frontmatter", {})
            linked_hunts = [h for h in fm.get("linked_hunts", []) if isinstance(h, str)]
            self._research_grounding = fm.get("grounding", "web_and_local")
            self._research_grounding_label = f"reused {research_id}"
            related_hunts = linked_hunts
            content = reused_doc.get("content", "")
            if "describes no observable adversary behavior" in content.lower():
                describes_behavior = False
            self.trail.step(
                "research",
                "%s reused from workspace (<%dd old, topic %s); saved web searches & LLM calls; related hunts: %s",
                research_id,
                self.settings.research_reuse_max_age_days,
                clip(topic, 60),
                ", ".join(related_hunts) if related_hunts else "none",
            )
        else:
            try:
                log_payload_metrics(
                    "research", f"{topic}\n{research_context}", self.settings.hecate_llm_model
                )
                with self.metrics.measure("research") as measured:
                    research_result = self.hecate.research_new(
                        topic=topic,
                        technique=technique,
                        depth=research_depth,
                        timeout_sec=self.settings.llm_timeout_sec,
                        web_search_enabled=intel_has_narrative,
                        source_context=research_context,
                    )
                    measured.set_usage(research_result.usage)
            except HecateError as exc:
                if is_llm_upstream_error(str(exc)):
                    self._record_llm_unhealthy(str(exc))
                log.error(
                    "hecate-agent research new failed (%s); refusing to generate without configured research context",
                    exc,
                )
                self._refund_reserved_slot(state)
                return (
                    None,
                    [],
                    RunResult(outcome="research_error", detail=str(exc), parked_count=parked_count),
                )

            if research_result.is_empty:
                log.error(
                    "hecate-agent research new produced no research_id; refusing to generate without configured research context"
                )
                self._refund_reserved_slot(state)
                return None, [], RunResult(outcome="research_empty", parked_count=parked_count)

            research_id = research_result.research_id
            research_candidate = self.settings.hecate_workspace / "research" / f"{research_id}.md"
            self._created_research_path = (
                research_candidate if research_candidate.is_file() else None
            )
            related_hunts = research_result.related_hunts
            self._research_grounding = research_result.grounding
            self._research_grounding_label = research_result.grounding_label()
            describes_behavior = research_result.describes_behavior
            self.trail.step(
                "research",
                "%s done in %.0fs; context quality: %s; describes adversary behavior: %s; related hunts: %s",
                research_id,
                self.trail.elapsed - research_started,
                self._research_grounding_label,
                "yes" if describes_behavior else "NO",
                listing(related_hunts),
            )
            if intel_has_narrative and research_result.grounding == "source-only":
                log.warning(
                    "Research %s ran source-only (%s); it will not count as evidence for techniques or grounding.",
                    research_id,
                    research_result.web_search_note or "no web searches",
                )
                self.trail.step(
                    "research",
                    "SOURCE-ONLY: web search was requested but none succeeded; "
                    "research is not counted as evidence this cycle",
                )

        if self.settings.cti_triage == "park" and intel_has_narrative and not describes_behavior:
            reason = (
                f"research {research_id} found no adversary behavior to hunt in it "
                "(commentary, product or opinion content)"
            )
            try:
                park(self.settings.cti_queue_dir_resolved, item, reason)
            except OSError as exc:
                log.warning("Could not park CTI item (%s); drafting it instead.", exc)
            else:
                self.trail.step("research", "park: %s; draft and research slots refunded", reason)
                log.info(
                    "Parking CTI item from %s (%s): %s",
                    item.source,
                    item.title[:60] or "untitled",
                    reason,
                )
                self._refund_reserved_slot(state)
                self._mutate_state(state, lambda s: s.refund_research())
                self._advance_past(item)
                return (
                    None,
                    [],
                    RunResult(
                        outcome="parked_after_research",
                        detail=reason,
                        research_id=research_id,
                        parked_count=parked_count + 1,
                    ),
                )

        log.info("Research %s is ready as background context", research_id)
        return research_id, related_hunts, None

    def _execute_hypothesis_phase(
        self,
        item: CTIItem,
        *,
        primary_intel_context: str,
        research_id: str | None,
        intel_has_narrative: bool,
        sweep_inventory: dict[str, int],
        state: OrchestratorState,
        parked_count: int,
    ) -> tuple[Any, RunResult | None]:
        """Synthesize threat hypothesis and structured indicator provenance."""
        if sweep_inventory:
            log.info(
                "CTI is an indicator dump (%d indicators, %d type(s)); building a sweep "
                "draft directly instead of generating a behavioral hypothesis.",
                sum(sweep_inventory.values()),
                len(sweep_inventory),
            )
            hypothesis = build_indicator_sweep(item.content, title=item.title or None)
        else:
            self.trail.step(
                "hypothesis",
                "asking the model%s%s",
                f" (research context {research_id})" if research_id else " (no research context)",
                "" if intel_has_narrative else "; constrained to indicator presence",
            )
            hypothesis_started = self.trail.elapsed
            log_payload_metrics(
                "hypothesis_generation", primary_intel_context, self.settings.hecate_llm_model
            )
            try:
                with self.metrics.measure("hypothesis_generation") as measured:
                    hypothesis = self.hecate.hypothesis_generator(
                        threat_intel=primary_intel_context,
                        research_id=research_id,
                        timeout_sec=self.settings.llm_timeout_sec,
                        indicators_only=not intel_has_narrative,
                    )
                    measured.set_usage(hypothesis.usage)
                    if hypothesis.fallback:
                        measured.set_status("partial")
            except HecateError as exc:
                log.error("hecate hypothesis-generator failed: %s", exc)
                if is_llm_upstream_error(str(exc)):
                    self._rollback_incomplete_research()
                    self._refund_reserved_slot(state)
                    self._record_llm_unhealthy(str(exc))
                    return None, RunResult(
                        outcome="llm_error",
                        detail=str(exc),
                        parked_count=parked_count,
                    )
                return None, self._handle_item_failure(
                    item, "hecate_error", str(exc), parked_count, state
                )

        if not sweep_inventory and getattr(hypothesis, "fallback", False):
            log.warning(
                "hecate fell back to template hypothesis (LLM unavailable); "
                "refusing to write degraded draft, refunding quota, and leaving CTI queued."
            )
            self.trail.step(
                "hypothesis",
                "aborted: template fallback returned (LLM unavailable); quota refunded",
            )
            self._rollback_incomplete_research()
            self._refund_reserved_slot(state)
            self._record_llm_unhealthy("hypothesis fell back to template (LLM unavailable)")
            return None, RunResult(
                outcome="hypothesis_fallback",
                detail="LLM hypothesis generation fell back to template",
                parked_count=parked_count,
            )

        repaired = _fill_empty_source_slot(hypothesis.hypothesis, item.title)
        if repaired != hypothesis.hypothesis:
            log.info("Filled empty [source] slot in indicator-sweep hypothesis from CTI title.")
            hypothesis.hypothesis = repaired

        if getattr(hypothesis, "indicator_records", None):
            from hecate_agent.core.provenance import IndicatorRecord, well_formed
            from hecate_agent.core.source_evidence import normalise

            evidence = self._source_evidence
            source_text = normalise(
                primary_intel_context + "\n" + (evidence.text if evidence is not None else "")
            )
            feed_values = {
                normalise(str(v))
                for values in (item.metadata.get("indicators") or {}).values()
                for v in values
            }
            added = 0
            unsourced: list[str] = []
            for r in hypothesis.indicator_records:
                try:
                    if "source" not in r:
                        r["source"] = "cti"
                    rec = IndicatorRecord.from_dict(r)
                    value = normalise(rec.value)
                    if not well_formed(rec.value, rec.type) or (
                        value not in feed_values and value not in source_text
                    ):
                        unsourced.append(rec.value)
                        continue
                    if _merge_indicator_record(self._indicator_records, rec):
                        added += 1
                except Exception as exc:
                    log.warning("Failed to parse indicator record from hypothesis: %s", exc)
            if unsourced:
                self.trail.step(
                    "hypothesis",
                    "dropped %d indicator(s) the source does not contain: %s",
                    len(unsourced),
                    listing(unsourced),
                )
            if added > 0:
                log.info("Appended %d structured indicator(s) from hypothesis extraction.", added)

        if not sweep_inventory:
            self.trail.step(
                "hypothesis",
                'done in %.0fs: "%s"',
                self.trail.elapsed - hypothesis_started,
                clip(hypothesis.hypothesis, 140),
            )
            if not hypothesis.is_threat_report:
                why = clip(hypothesis.low_confidence_reason, 120) or "no reason given"
                self.trail.step("hypothesis", "model judged this NOT a threat report: %s", why)

                if self.settings.cti_triage == "park":
                    reason = f"hypothesis model judged this NOT a threat report: {why}"
                    try:
                        park(self.settings.cti_queue_dir_resolved, item, reason)
                    except OSError as exc:
                        log.warning("Could not park CTI item (%s); drafting it instead.", exc)
                    else:
                        self.trail.step("hypothesis", "park: %s; draft slot refunded", reason)
                        log.info(
                            "Parking CTI item from %s (%s): %s",
                            item.source,
                            item.title[:60] or "untitled",
                            reason,
                        )
                        self._refund_reserved_slot(state)
                        self._advance_past(item)
                        return None, RunResult(
                            outcome="parked_after_hypothesis",
                            detail=reason,
                            research_id=research_id,
                            parked_count=parked_count + 1,
                        )

        if hypothesis.is_empty:
            log.warning("hecate returned empty hypothesis; refunding quota and leaving CTI.")
            self._refund_reserved_slot(state)
            return None, RunResult(outcome="empty_hypothesis", parked_count=parked_count)

        return hypothesis, None

    def _execute_grounding_and_ttps_phase(
        self,
        item: CTIItem,
        *,
        hypothesis: Any,
        research_id: str | None,
        sweep_inventory: dict[str, int],
        state: OrchestratorState,
        parked_count: int,
    ) -> tuple[list[str], list[str], dict[str, TechniqueFact], RunResult | None]:
        """Ground extracted techniques against ATT&CK, platform scopes, and claim evidence."""
        model_techniques = list(hypothesis.techniques)
        cti_techniques = [str(t) for t in (item.metadata.get("techniques") or [])]

        candidates: list[tuple[str, str]] = []
        self._wording_matched = []
        self._unevidenced_dropped = []
        if not sweep_inventory:
            with self.metrics.measure("technique_candidates"):
                candidates = self.hecate.candidate_techniques(self._technique_text(item))
            self.trail.step(
                "techniques",
                "matched in the intel's wording: %s",
                listing(f"{tid} {name}" for tid, name in candidates),
            )
        self._wording_matched = [tid for tid, _ in candidates]

        behaviour: list[Any] = []
        evidence_texts = self._evidence_texts(item, research_id)
        if not sweep_inventory:
            from hecate_agent.core.technique_evidence import map_behaviours

            behaviour = map_behaviours(evidence_texts)
            observed = [e.technique_id for e in behaviour if e.status == "observed"]
            self.trail.step(
                "techniques",
                "described behaviour observed: %s; capability only: %s",
                listing(observed),
                listing(e.technique_id for e in behaviour if e.status == "capability"),
            )
            self._wording_matched = list(dict.fromkeys([*self._wording_matched, *observed]))
        observed_ids = [e.technique_id for e in behaviour if e.status == "observed"]
        with self.metrics.measure("technique_validation"):
            hypothesis.techniques = merge_techniques(
                [*cti_techniques, *(tid for tid, _ in candidates), *observed_ids],
                hypothesis.techniques,
            )
        self.trail.step(
            "techniques",
            "model chose %s; CTI asserted %s -> merged %s",
            listing(model_techniques),
            listing(cti_techniques),
            listing(hypothesis.techniques),
        )
        with self.metrics.measure("technique_validation"):
            hypothesis.techniques = self._drop_unevidenced_techniques(
                hypothesis.techniques,
                protected=[*cti_techniques, *(tid for tid, _ in candidates), *observed_ids],
                cti_text=self._technique_text(item),
                research_text="",
            )

            if not sweep_inventory:
                hypothesis.techniques = self._gate_on_observed_use(
                    hypothesis.techniques,
                    cti_techniques,
                    behaviour,
                    evidence_texts,
                    item=item,
                )

        indicator_types = list((item.metadata.get("indicators") or {}).keys())
        for source in derive_data_sources(hypothesis.techniques, indicator_types):
            if source not in hypothesis.data_sources:
                hypothesis.data_sources.append(source)

        technique_facts: dict[str, TechniqueFact] = {}
        with self.metrics.measure("attack_lookup"):
            tactics, platforms = self._resolve_ttps(
                hypothesis.techniques,
                scope_text=" ".join([hypothesis.hypothesis, hypothesis.location]),
                facts=technique_facts,
                protected=[*cti_techniques, *(tid for tid, _ in candidates), *observed_ids],
                asserted=cti_techniques,
                intel_text=self._primary_evidence_text(item),
                specimen=self._specimen_platforms(item),
            )

        if (
            sweep_inventory
            and not hypothesis.techniques
            and item.metadata.get("vt_behavior_graphs")
        ):
            pivot = vt_behavior_pivot(
                item,
                indicator_types=indicator_types,
                lookup_fn=lambda tid: self.hecate.lookup_technique(
                    tid, timeout_sec=self.settings.llm_timeout_sec
                ),
            )
            if pivot is not None:
                self._vt_pivot_techniques = pivot.techniques
                self._vt_pivot_observables = pivot.observables
                self._vt_pivot_context = pivot.context_text
                if not platforms and pivot.platforms:
                    platforms = list(pivot.platforms)
                for tactic in pivot.tactics:
                    if tactic not in tactics:
                        tactics.append(tactic)
                for source in pivot.data_sources:
                    if source not in hypothesis.data_sources:
                        hypothesis.data_sources.append(source)
                for tid, fact in pivot.technique_facts.items():
                    technique_facts.setdefault(tid, fact)
                self.trail.step(
                    "vt_pivot",
                    "pivoted from VT behavior graph: %d technique(s) %s, platforms %s, %d sandbox observable(s)",
                    len(pivot.techniques),
                    listing(pivot.techniques),
                    listing(platforms, "unscoped"),
                    len(pivot.observables),
                )

        hypothesis.data_sources = platform_consistent_data_sources(
            hypothesis.data_sources, platforms
        )
        self.trail.step(
            "scope",
            "platforms %s; tactics %s; data sources %s",
            listing(platforms, "unscoped"),
            listing(tactics),
            listing(hypothesis.data_sources),
        )

        kept_observables = substantive_observables(hypothesis.observables)
        if kept_observables != hypothesis.observables:
            log.info(
                "Dropped %d observable(s) that restated a telemetry category or were templates",
                len(hypothesis.observables) - len(kept_observables),
            )
        hypothesis.observables = kept_observables or [_NO_OBSERVABLES]

        kept_techniques = [
            t
            for t in hypothesis.techniques
            if (t.upper() not in technique_facts or technique_facts[t.upper()].valid)
            and t.upper() not in self._platform_dropped
        ]
        unknown = [
            t
            for t in hypothesis.techniques
            if t not in kept_techniques and t.upper() not in self._platform_dropped
        ]
        if unknown:
            self.trail.step("techniques", "dropped IDs not in ATT&CK: %s", listing(unknown))
        hypothesis.techniques = kept_techniques
        self._technique_evidence = [
            e
            for e in self._technique_evidence
            if e.get("technique_id", "").upper() not in self._platform_dropped
        ]
        self._audit_claims(hypothesis, self._primary_evidence_text(item), platforms)

        if (
            self.settings.cti_triage == "park"
            and not hypothesis.techniques
            and not sweep_inventory
            and not (item.metadata.get("indicators") or {})
        ):
            reason = "no ATT&CK technique survived grounding and the intel names no indicators"
            try:
                park(self.settings.cti_queue_dir_resolved, item, reason)
            except OSError as exc:
                log.warning("Could not park CTI item (%s); drafting it instead.", exc)
            else:
                self.trail.step("techniques", "park: %s; draft slot refunded", reason)
                log.info(
                    "Parking CTI item from %s (%s): %s",
                    item.source,
                    item.title[:60] or "untitled",
                    reason,
                )
                self._refund_reserved_slot(state)
                self._advance_past(item)
                return (
                    [],
                    [],
                    {},
                    RunResult(
                        outcome="parked_no_techniques",
                        detail=reason,
                        research_id=research_id,
                        parked_count=parked_count + 1,
                    ),
                )

        if not hypothesis.actor.strip():
            attributed = attributed_actor(item.content)
            if attributed:
                self.trail.step("scope", "actor from the intel's attribution: %s", attributed)
                hypothesis.actor = attributed

        from hecate_runner.claim_provenance import verify_claim_citations

        self._claim_evidence = verify_claim_citations(
            hypothesis=hypothesis,
            citations=getattr(hypothesis, "evidence_citations", []),
            feed_text=item.content,
            primary_source_text=(
                self._source_evidence.text if self._source_evidence is not None else ""
            ),
            source_url=item.source_url,
            source_name=item.source,
        )
        quote_checks = Counter(row["status"] for row in self._claim_evidence)
        if self._claim_evidence:
            self.trail.step(
                "claim_evidence",
                "%d claim reference(s): %s",
                len(self._claim_evidence),
                ", ".join(f"{count} {status}" for status, count in sorted(quote_checks.items())),
            )

        if (
            not hypothesis.actor
            or not hypothesis.actor.strip()
            or hypothesis.actor == "[Review CTI and populate]"
        ):
            cve_match = re.search(r"CVE-\d{4}-\d{4,}", item.content, re.IGNORECASE)
            if cve_match:
                hypothesis.actor = (
                    f"Unattributed (threat actors exploiting {cve_match.group(0).upper()})"
                )
            else:
                hypothesis.actor = "Unattributed"

        return tactics, platforms, technique_facts, None

    def _execute_drafting_and_publishing_phase(
        self,
        item: CTIItem,
        *,
        hypothesis: Any,
        research_id: str | None,
        tactics: list[str],
        platforms: list[str],
        technique_facts: dict[str, TechniqueFact],
        related_hunts: list[str],
        state: OrchestratorState,
        parked_count: int,
        activation_gate_reason: str = "",
        activation_gate_targets: list[str] | None = None,
    ) -> RunResult:
        """Write hunt draft to disk, trigger Sigma derivations/BAS validations, and publish."""
        try:
            with hunt_id_lock(self.settings.hunts_root):
                hunt_id = next_hunt_id(self.settings.hunts_root)
                req = DraftHuntRequest(
                    hunt_id=hunt_id,
                    threat_intel=item.content,
                    hypothesis=hypothesis,
                    generated_at=datetime.now(UTC),
                    research_id=research_id,
                    tactics=tactics,
                    platforms=platforms,
                    source_url=item.source_url,
                    related_hunts=related_hunts,
                    source_evidence=(
                        self._source_evidence.to_dict() if self._source_evidence is not None else {}
                    ),
                    indicator_records=[r.to_dict() for r in self._indicator_records],
                    research_grounding=self._research_grounding_label,
                    technique_evidence=self._technique_evidence,
                    claim_audit=self._claim_audit,
                    claim_evidence=self._claim_evidence,
                    detection_guidance=self._detection_guidance,
                    enrichment_citations=list(self._enrichment_citations),
                    activation_gate_reason=activation_gate_reason,
                    activation_gate_targets=list(activation_gate_targets or []),
                )
                req.grounding_section = self._grounding_section(req, item, technique_facts)
                with self.metrics.measure("draft_write"):
                    path = write_draft(req, self.settings.hunts_root)
                self.trail.step("write", "%s written to %s", hunt_id, path)
        except OSError as exc:
            log.error("Failed to allocate/write draft hunt file: %s", exc)
            return self._handle_item_failure(item, "write_error", str(exc), parked_count, state)

        self._sigma_upstream_error = None
        if self.settings.sigma_generation_enabled:
            self._attach_sigma_rules(req, path, item, technique_facts)

        sigma_llm_err = getattr(self, "_sigma_upstream_error", None)
        if sigma_llm_err:
            log.warning(
                "Rolling back %s because Sigma generation failed on an upstream LLM error (%s); "
                "CTI stays queued and draft quota is refunded.",
                hunt_id,
                sigma_llm_err,
            )
            path.unlink(missing_ok=True)
            shutil.rmtree(self.settings.hecate_workspace / "queries" / hunt_id, ignore_errors=True)
            self._rollback_incomplete_research()
            self._refund_reserved_slot(state)
            self._record_llm_unhealthy(sigma_llm_err)
            self.trail.step("sigma", "rolled back %s due to upstream LLM failure", hunt_id)
            return RunResult(
                outcome="llm_error",
                detail=sigma_llm_err,
                parked_count=parked_count,
            )

        clear_retry(self.settings.cti_queue_dir_resolved, item)
        if research_id:
            try:
                self.hecate.link_research_to_hunt(
                    research_id, hunt_id, timeout_sec=self.settings.llm_timeout_sec
                )
            except HecateError as exc:
                log.warning(
                    "Could not link %s back to %s (%s); the hunt still records "
                    "spawned_from, so the forward reference is intact.",
                    hunt_id,
                    research_id,
                    exc,
                )

        try:
            self.cti.acknowledge(item)
            if not self._state_file_backed:
                state.save(self.settings.state_file)
        except Exception as exc:  # isolate from the top-level guard
            log.warning(
                "Failed to acknowledge CTI item or save state after successfully drafting %s (%s); "
                "this item may be re-drafted under a new ID next cycle.",
                hunt_id,
                exc,
            )

        log.info(
            "Draft %s created at %s (research=%s, drafts today: %d/%d, sweeps today: %d/%d)",
            hunt_id,
            path,
            research_id or "none",
            state.drafts_today,
            self.settings.max_drafts_per_day,
            state.sweeps_today,
            self.settings.max_indicator_sweeps_per_day,
        )

        result = RunResult(
            outcome="draft_created",
            detail=(f"activation_gate: {activation_gate_reason}" if activation_gate_reason else ""),
            hunt_id=hunt_id,
            draft_path=path,
            research_id=research_id,
        )

        self._publish_github(hunt_id)
        self._publish_misp(hunt_id)
        self._notify_cycle(result)

        return result

    def _run_body(self, state: OrchestratorState, *, dry_run: bool) -> RunResult:
        """Execute one orchestrator cycle through its modular pipeline stages."""
        self._reset_cycle_context()
        self._reserved_quota_kind = "none"
        with self.metrics.measure("cti_intake"):
            item, skipped, parked_count = self._next_actionable_item()
        if item is None:
            if skipped:
                log.info("No actionable CTI this cycle; %d item(s) had nothing to hunt.", skipped)
                return RunResult(
                    outcome="no_actionable_cti",
                    detail=f"skipped {skipped}",
                    parked_count=parked_count,
                )
            log.info("No CTI in queue; nothing to do this cycle.")
            return RunResult(outcome="no_cti", parked_count=parked_count)

        log.info("Picked up CTI item from %s (%d chars)", item.source, len(item.content))
        self.metrics.set_source(item.source, item.identifier)

        # 1. Campaign Clustering & Incremental Enrichment
        if corr_result := self._try_campaign_correlation(
            item, state=state, parked_count=parked_count, dry_run=dry_run
        ):
            return corr_result

        # 1b. Early estate scope gate — park clear foreign targets before quota,
        # enrichment, or research spend. Ambiguous items stay in-scope here and
        # are re-checked after hypothesis/platform grounding (step 6b).
        scope_mode = getattr(self.settings, "estate_scope_mode", "park_cti")
        activation_gate_reason = ""
        activation_gate_targets: list[str] = []
        estate_filter = (
            EstateScopeFilter.from_workspace(self.settings.hecate_workspace)
            if scope_mode in {"park_cti", "parked_draft"}
            else None
        )
        if estate_filter is not None:
            early_decision = estate_filter.evaluate(item)
            if not early_decision.in_scope:
                if scope_mode == "park_cti":
                    reason = f"out of estate scope: {early_decision.reason}"
                    try:
                        park(self.settings.cti_queue_dir_resolved, item, reason)
                    except OSError as exc:
                        log.warning(
                            "Could not park out-of-scope CTI item (%s); drafting with activation gate.",
                            exc,
                        )
                        activation_gate_reason = f"Out of estate scope: {early_decision.reason}"
                        activation_gate_targets = list(early_decision.detected_targets)
                    else:
                        self.trail.step(
                            "scope",
                            "park before enrichment: %s",
                            reason,
                        )
                        log.info(
                            "Parking out-of-scope CTI item from %s (%s) before enrichment: %s",
                            item.source,
                            item.title[:60] or "untitled",
                            reason,
                        )
                        self._advance_past(item)
                        return RunResult(
                            outcome="parked_out_of_scope",
                            detail=reason,
                            parked_count=parked_count + 1,
                        )
                else:
                    activation_gate_reason = f"Out of estate scope: {early_decision.reason}"
                    activation_gate_targets = list(early_decision.detected_targets)
                    self.trail.step(
                        "scope",
                        "activation_gate before enrichment: %s",
                        early_decision.reason,
                    )

        # 1c. Pre-cycle LLM health / credential check — avoid spending quota or
        # creating partial research before hitting an expired API key or dead provider.
        if llm_preflight_result := self._check_llm_preflight(parked_count, dry_run=dry_run):
            return llm_preflight_result

        # 2. Spacing and Quota Reservation
        if quota_result := self._check_quotas_and_spacing(
            item, state=state, parked_count=parked_count, dry_run=dry_run
        ):
            return quota_result

        # 3. Enrichment and Context Aggregation
        (
            primary_intel_context,
            research_context,
            intel_has_narrative,
            sweep_inventory,
            enrich_result,
        ) = self._execute_enrichment_phase(item, state=state, parked_count=parked_count)
        if enrich_result is not None:
            return enrich_result

        # 4. Research Phase
        research_id, related_hunts, research_result = self._execute_research_phase(
            item,
            research_context=research_context,
            intel_has_narrative=intel_has_narrative,
            sweep_inventory=sweep_inventory,
            state=state,
            parked_count=parked_count,
            activation_gated=bool(activation_gate_reason),
        )
        if research_result is not None:
            return research_result

        # 5. Hypothesis Phase
        hypothesis, hypothesis_result = self._execute_hypothesis_phase(
            item,
            primary_intel_context=primary_intel_context,
            research_id=research_id,
            intel_has_narrative=intel_has_narrative,
            sweep_inventory=sweep_inventory,
            state=state,
            parked_count=parked_count,
        )
        if hypothesis_result is not None:
            return hypothesis_result

        # 6. Grounding, TTPs & Claim Audit Phase
        tactics, platforms, technique_facts, grounding_result = (
            self._execute_grounding_and_ttps_phase(
                item,
                hypothesis=hypothesis,
                research_id=research_id,
                sweep_inventory=sweep_inventory,
                state=state,
                parked_count=parked_count,
            )
        )
        if grounding_result is not None:
            return grounding_result

        # 6b. Late estate scope gate — hypothesis text + grounded platforms only.
        # Early-gated parked_draft items already carry activation_gate_reason.
        if estate_filter is not None and not activation_gate_reason:
            decision = estate_filter.evaluate(
                item,
                hypothesis_text=getattr(hypothesis, "hypothesis", "") or "",
                platforms=platforms,
            )
            if not decision.in_scope:
                if scope_mode == "park_cti":
                    reason = f"out of estate scope: {decision.reason}"
                    try:
                        park(self.settings.cti_queue_dir_resolved, item, reason)
                    except OSError as exc:
                        log.warning(
                            "Could not park out-of-scope CTI item (%s); drafting with activation gate.",
                            exc,
                        )
                        activation_gate_reason = f"Out of estate scope: {decision.reason}"
                        activation_gate_targets = list(decision.detected_targets)
                    else:
                        self.trail.step("scope", "park: %s; draft slot refunded", reason)
                        log.info(
                            "Parking out-of-scope CTI item from %s (%s): %s",
                            item.source,
                            item.title[:60] or "untitled",
                            reason,
                        )
                        self._refund_reserved_slot(state)
                        self._advance_past(item)
                        return RunResult(
                            outcome="parked_out_of_scope",
                            detail=reason,
                            research_id=research_id,
                            parked_count=parked_count + 1,
                        )
                else:
                    activation_gate_reason = f"Out of estate scope: {decision.reason}"
                    activation_gate_targets = list(decision.detected_targets)
                    self.trail.step(
                        "scope",
                        "activation_gate: %s (authoring as parked draft)",
                        decision.reason,
                    )

        # 7. Drafting, Publication & Notifications Phase
        return self._execute_drafting_and_publishing_phase(
            item,
            hypothesis=hypothesis,
            research_id=research_id,
            tactics=tactics,
            platforms=platforms,
            technique_facts=technique_facts,
            related_hunts=related_hunts,
            state=state,
            parked_count=parked_count,
            activation_gate_reason=activation_gate_reason,
            activation_gate_targets=activation_gate_targets,
        )


# --- Factory ---------------------------------------------------------------


def build_default_orchestrator(
    settings: Settings,
    ignore_quota: bool = False,
    cti_provider: CTIProvider | None = None,
) -> Orchestrator:
    """Wire up the standard orchestrator from settings alone."""
    if ignore_quota:
        settings = settings.model_copy(
            update={
                "max_drafts_per_day": 999999,
                "max_indicator_sweeps_per_day": 999999,
                "max_research_runs_per_day": 999999,
            }
        )
    hecate = HecateClient(
        hecate_bin=settings.hecate_bin_resolved,
        workspace=settings.hecate_workspace,
        env_overrides=settings.env_for_hecate(),
        default_timeout_sec=settings.llm_timeout_sec,
    )
    if cti_provider is None:
        cti_provider = get_provider(settings.cti_provider, settings=settings)
    notify = functools.partial(notify_draft_created, settings)
    return Orchestrator(settings=settings, hecate=hecate, cti_provider=cti_provider, notify=notify)


def build_orchestrator_for_item(
    settings: Settings, item: CTIItem, ignore_quota: bool = False
) -> Orchestrator:
    """The standard orchestrator, reading one supplied item in place of the configured feeds.

    Only intake differs from a scheduled cycle. Triage is off, since someone
    chose this item; the quotas, the drafting stages and every check after
    them are the cycle's own.
    """
    from hecate_runner.cti.single import SingleItemProvider

    updates: dict[str, Any] = {"cti_triage": "off"}
    if ignore_quota:
        updates["max_drafts_per_day"] = 999999
        updates["max_indicator_sweeps_per_day"] = 999999
        updates["max_research_runs_per_day"] = 999999
    settings = settings.model_copy(update=updates)
    hecate = HecateClient(
        hecate_bin=settings.hecate_bin_resolved,
        workspace=settings.hecate_workspace,
        env_overrides=settings.env_for_hecate(),
        default_timeout_sec=settings.llm_timeout_sec,
    )
    cti = SingleItemProvider(item)
    notify = functools.partial(notify_draft_created, settings)
    return Orchestrator(settings=settings, hecate=hecate, cti_provider=cti, notify=notify)
