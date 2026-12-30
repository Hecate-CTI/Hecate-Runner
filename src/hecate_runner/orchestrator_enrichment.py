"""CTI enrichment stages for the Runner orchestrator."""

from __future__ import annotations

import json
import logging
import os
from collections.abc import Callable
from concurrent.futures import as_completed
from pathlib import Path
from typing import TYPE_CHECKING, Any

from hecate_agent.core.data_rules import LabelledThreadPoolExecutor, outside_allowed

from hecate_runner.cti import CTIItem
from hecate_runner.indicator_sweep import parse_indicator_inventory
from hecate_runner.orchestrator_derivations import (
    _indicator_only_source,
    _merge_indicator_record,
    enrichment_trail_lines,
    has_narrative,
)

if TYPE_CHECKING:
    from hecate_runner.config import Settings
    from hecate_runner.orchestrator import RunResult
    from hecate_runner.state import OrchestratorState
    from hecate_runner.trail import CycleTrail

log = logging.getLogger("hecate_runner.orchestrator")


class OrchestratorEnrichmentMixin:
    """Run intake routing, indicator lookup, and secondary CTI enrichment."""

    settings: Settings
    trail: CycleTrail
    _indicator_records: list[Any]
    _enriched_context: str
    _enrichment_citations: list[dict[str, str]]

    if TYPE_CHECKING:
        _source_evidence: Any

        def _mutate_state(
            self,
            state: OrchestratorState,
            fn: Callable[[OrchestratorState], bool],
        ) -> bool: ...

        def _refund_reserved_slot(self, state: OrchestratorState) -> None: ...
        def _gather_source_evidence(self, item: CTIItem) -> None: ...
        def _demote_tooling_artifacts(self, item: CTIItem) -> None: ...

    def _execute_enrichment_phase(
        self,
        item: CTIItem,
        *,
        state: OrchestratorState,
        parked_count: int,
    ) -> tuple[str, str, bool, dict[str, int], RunResult | None]:
        """Prepare primary evidence, then gather separately labeled enrichment."""
        if self.settings.draft_telemetry:
            # No source fetches, secondary context, or intake notifications.
            narrative = self._item_has_narrative(item, _indicator_only_source(item))
            return item.content, "", narrative, self._sweep_inventory(item, narrative), None
        if outside_allowed():
            self._send_threat_intake_notification(item)

        source_is_indicator_only = _indicator_only_source(item)
        intel_has_narrative = self._item_has_narrative(item, source_is_indicator_only)
        sweep_inventory = self._sweep_inventory(item, intel_has_narrative)
        self._record_enrichment_route(intel_has_narrative, sweep_inventory)

        quota_result = self._reserve_research_quota(
            item,
            state=state,
            intel_has_narrative=intel_has_narrative,
            sweep_inventory=sweep_inventory,
            parked_count=parked_count,
        )
        if quota_result is not None:
            return "", "", intel_has_narrative, sweep_inventory, quota_result

        source_block = self._prepare_source_evidence(item, source_is_indicator_only)
        normalized, observable_count = self._extract_and_record_indicators(
            item, source_is_indicator_only
        )
        if outside_allowed():
            self._enriched_context = self._lookup_osint(item, source_is_indicator_only)
            catalog_context = self._lookup_catalog_context(item)
        else:
            self._enriched_context = catalog_context = ""
            self.trail.step("enrichment", "skipped: private input is not sent to outside services")
        if catalog_context:
            self._enriched_context = self._join_context(self._enriched_context, catalog_context)

        vt_context = (
            self._lookup_vt_behavior(item, normalized, observable_count)
            if outside_allowed()
            else ""
        )
        if vt_context:
            self._enriched_context = self._join_context(self._enriched_context, vt_context)

        primary_intel_context = (
            f"{item.content}\n\n{source_block}" if source_block else item.content
        )
        research_context = primary_intel_context
        if self._enriched_context:
            research_context += (
                "\n\nSECONDARY OSINT ENRICHMENT (context lead only; not source evidence):\n"
                + self._enriched_context
            )
        return primary_intel_context, research_context, intel_has_narrative, sweep_inventory, None

    def _send_threat_intake_notification(self, item: CTIItem) -> None:
        try:
            from hecate_runner.notifications import notify_threat_intake

            notify_threat_intake(self.settings, item)
        except Exception as exc:
            log.warning("Threat-intake Slack notification failed (%s)", exc)

    @staticmethod
    def _item_has_narrative(item: CTIItem, source_is_indicator_only: bool) -> bool:
        return not source_is_indicator_only and (
            item.metadata.get("processing_track") == "deep" or has_narrative(item.content)
        )

    @staticmethod
    def _sweep_inventory(item: CTIItem, intel_has_narrative: bool) -> dict[str, int]:
        if intel_has_narrative:
            return {}
        if item.source.lower() == "otx" and isinstance(
            inventory := item.metadata.get("indicator_inventory"), dict
        ):
            return inventory
        return parse_indicator_inventory(item.content)

    def _record_enrichment_route(
        self,
        intel_has_narrative: bool,
        sweep_inventory: dict[str, int],
    ) -> None:
        if not intel_has_narrative:
            log.info(
                "CTI item has no behavior evidence (indicator/sample metadata); disabling web search and "
                "constraining the hypothesis to indicator presence for this cycle."
            )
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

    def _reserve_research_quota(
        self,
        item: CTIItem,
        *,
        state: OrchestratorState,
        intel_has_narrative: bool,
        sweep_inventory: dict[str, int],
        parked_count: int,
    ) -> RunResult | None:
        skip_research_quota = bool(item.metadata.get("reference_only")) or item.metadata.get(
            "evidence_profile"
        ) in {"vulnerability_template"}
        if (
            sweep_inventory
            or not self.settings.research_enabled
            or not intel_has_narrative
            or skip_research_quota
            or self._mutate_state(
                state,
                lambda current: current.check_and_reserve_research(
                    self.settings.max_research_runs_per_day,
                    max_attempts=self.settings.max_research_attempts_per_day,
                ),
            )
        ):
            return None

        log.warning(
            "Daily research quota reached (%d). Leaving CTI in queue for next cycle.",
            self.settings.max_research_runs_per_day,
        )
        self._refund_reserved_slot(state)
        from hecate_runner.orchestrator import RunResult

        return RunResult(
            outcome="research_quota_reached",
            detail=f"{state.research_runs_today}/{self.settings.max_research_runs_per_day}",
            parked_count=parked_count,
        )

    def _prepare_source_evidence(self, item: CTIItem, source_is_indicator_only: bool) -> str:
        if source_is_indicator_only:
            self.trail.step(
                "source",
                "provider marks this as sample/indicator metadata; using the feed record only",
            )
            return ""
        self._gather_source_evidence(item)
        self._demote_tooling_artifacts(item)
        evidence = self._source_evidence
        return evidence.summary_block() if evidence is not None and evidence.artifacts else ""

    @staticmethod
    def _indicator_text(item: CTIItem) -> str:
        if item.source.lower() == "otx":
            return str(item.metadata.get("indicator_context") or "")
        return item.content

    def _extract_and_record_indicators(
        self, item: CTIItem, source_is_indicator_only: bool
    ) -> tuple[dict[str, list[str]], int]:
        from hecate_agent.api import extract_indicators

        norm: dict[str, list[str]] = {}
        total = 0
        try:
            indicators = (
                {}
                if item.metadata.get("reference_only")
                else extract_indicators(self._indicator_text(item))
            )
            counts = {
                "ip": len(indicators.get("ips", [])),
                "hash": len(indicators.get("hashes", [])),
                "domain": len(indicators.get("domains", [])),
                "cve": len(indicators.get("cves", [])),
                "url": len(indicators.get("urls", [])),
            }
            total = sum(counts.values())
            if not total:
                self.trail.step("enrichment", "no observable IPs/hashes/domains in source")
                return norm, total

            detail = ", ".join(f"{count} {name}" for name, count in counts.items() if count)
            if source_is_indicator_only:
                self.trail.step(
                    "enrichment",
                    "%d indicator(s) (%s) extracted from sample metadata; secondary OSINT lookup skipped",
                    total,
                    detail,
                )
            else:
                self.trail.step(
                    "enrichment",
                    "%d observable(s) (%s) sent to OSINT lookup",
                    total,
                    detail,
                )

            norm = {
                "ipv4": indicators.get("ips", []),
                "domain": indicators.get("domains", []),
                "url": indicators.get("urls", []),
            }
            for value in indicators.get("hashes", []):
                kind = "sha256" if len(value) == 64 else ("sha1" if len(value) == 40 else "md5")
                norm.setdefault(kind, []).append(value)
            if indicators.get("cves"):
                norm["cve"] = indicators["cves"]

            item_indicators = item.metadata.setdefault("indicators", {})
            for kind, values in norm.items():
                if kind == "cve":
                    continue
                item_indicators.setdefault(kind, [])
                for value in values:
                    if value not in item_indicators[kind]:
                        item_indicators[kind].append(value)
            for value in norm.get("cve", []):
                item_indicators.setdefault("cve", [])
                if value not in item_indicators["cve"]:
                    item_indicators["cve"].append(value)

            from hecate_agent.core.provenance import records_from_cti

            for record in records_from_cti(norm):
                _merge_indicator_record(self._indicator_records, record)
        except Exception as exc:
            log.warning("Indicator extraction failed before enrichment: %s", exc)
        return norm, total

    def _lookup_osint(self, item: CTIItem, source_is_indicator_only: bool) -> str:
        from hecate_agent.api import generate_enrichment_summary

        text = self._indicator_text(item)
        stats: dict[str, dict[str, int]] = {}
        citations: list[dict[str, str]] = []
        context = (
            ""
            if source_is_indicator_only or item.metadata.get("reference_only") or not text
            else generate_enrichment_summary(text, stats, citations)
        )
        self._enrichment_citations = citations
        for service, line in enrichment_trail_lines(stats):
            self.trail.step(
                "enrichment",
                "%s: %s",
                service,
                line,
                data={"kind": "enrichment", "service": service, "summary": line, **stats[service]},
            )
        return context

    def _lookup_catalog_context(self, item: CTIItem) -> str:
        if not self.settings.catalog_enrichment_enabled or item.metadata.get("reference_only"):
            return ""

        from hecate_runner import cti
        from hecate_runner.cti.catalogs import CatalogProvider
        from hecate_runner.integration_health import record_health

        enabled = (
            self.settings.cti_multi_provider_names
            if self.settings.cti_provider == "multi"
            else [self.settings.cti_provider]
        )
        catalogs = [name for name in ("lolbas", "loldrivers", "gtfobins") if name in enabled]
        if not catalogs:
            return ""

        context_text = (
            str(item.metadata.get("catalog_context") or "")
            if item.source.lower() == "otx"
            else item.content
        )

        def enrich(catalog: str) -> tuple[str, list[Any] | None, str | None]:
            provider = cti.get_provider(catalog, settings=self.settings)
            if not isinstance(provider, CatalogProvider):
                return catalog, None, None
            try:
                return catalog, provider.enrich(context_text) or [], None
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

        matches_by_catalog: dict[str, list[Any]] = {}
        with LabelledThreadPoolExecutor(max_workers=min(3, len(catalogs))) as pool:
            futures = [pool.submit(enrich, name) for name in catalogs]
            for future in as_completed(futures):
                catalog, matches, error = future.result()
                if error:
                    log.warning("Catalog enrichment %s unavailable: %s", catalog, error)
                elif matches:
                    matches_by_catalog[catalog] = matches

        blocks = []
        for catalog in catalogs:
            matches = matches_by_catalog.get(catalog)
            if not matches:
                continue
            blocks.append(
                "Secondary capability reference (not incident evidence):\n"
                + json.dumps(matches, default=str)
            )
            self.trail.step(
                "enrichment",
                "%s: %d documented capability reference(s)",
                catalog,
                len(matches),
            )
        return "\n".join(blocks)

    def _lookup_vt_behavior(
        self, item: CTIItem, normalized: dict[str, list[str]], observable_count: int
    ) -> str:
        if not (
            self.settings.vt_behavior_enrichment
            and (self.settings.vt_api_key or os.environ.get("VT_API_KEY"))
            and observable_count
        ):
            return ""

        candidate_hashes = (
            normalized.get("sha256", []) + normalized.get("md5", []) + normalized.get("sha1", [])
        )[:2]
        if not candidate_hashes:
            return ""
        try:
            from hecate_agent.api import extract_vt_behavior_graph

            def lookup(value: str) -> tuple[str, dict[str, Any] | None]:
                return value, extract_vt_behavior_graph(value)

            graphs: dict[str, dict[str, Any]] = {}
            with LabelledThreadPoolExecutor(max_workers=min(2, len(candidate_hashes))) as pool:
                futures = [pool.submit(lookup, value) for value in candidate_hashes]
                for future in as_completed(futures):
                    value, graph = future.result()
                    if graph:
                        graphs[value] = graph

            blocks: list[str] = []
            for value in candidate_hashes:
                graph = graphs.get(value)
                if not graph:
                    continue
                techniques = [t["id"] for t in graph.get("mitre_techniques", [])]
                contacted_ips = graph.get("contacted_ips", [])
                contacted_domains = graph.get("contacted_domains", [])
                tags = graph.get("tags", [])
                dropped = graph.get("dropped_files", [])
                if not (techniques or contacted_ips or contacted_domains or tags):
                    continue
                self.trail.step(
                    "enrichment",
                    "VT behavior graph (%s...): %d technique(s), %d C2 IP(s), %d domain(s), %d tag(s)",
                    value[:10],
                    len(techniques),
                    len(contacted_ips),
                    len(contacted_domains),
                    len(tags),
                )
                item.metadata.setdefault("vt_behavior_graphs", []).append(
                    {"sample_hash": value, "graph": graph}
                )
                lines = [f"#### 🧬 VirusTotal Behavioral Graph ({value[:12]}...)"]
                if techniques:
                    lines.append(
                        f"- **Sandbox ATT&CK labels (context only):** {', '.join(techniques[:6])}"
                    )
                if tags:
                    lines.append(f"- **Capability Tags:** {', '.join(tags[:6])}")
                if contacted_ips:
                    lines.append(
                        f"- **Sandbox-contacted addresses (unverified role):** {', '.join(contacted_ips[:5])}"
                    )
                if contacted_domains:
                    lines.append(f"- **Resolved Hostnames:** {', '.join(contacted_domains[:5])}")
                if dropped:
                    lines.append(
                        f"- **Dropped Artifacts:** {', '.join(Path(path).name for path in dropped[:4])}"
                    )
                blocks.append("\n".join(lines))
            if not blocks:
                return ""
            return "\n\n### 🧬 VirusTotal Sandbox Execution Graph\n" + "\n\n".join(blocks)
        except Exception as exc:
            log.debug("VT behavior graph extraction omitted (%s)", exc)
            return ""

    @staticmethod
    def _join_context(first: str, second: str) -> str:
        return f"{first}\n\n{second}" if first and second else first or second
