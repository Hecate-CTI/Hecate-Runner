"""Historical production dry-run backtesting and noise-gate analysis.

Executes bounded read-only queries (COUNT-FIRST + bounded sample breakdown)
against configured SIEM backends over 1-90 day lookback windows to measure
expected daily alert volume, identify concentrated noisy entities, propose
exclusions for human review, and enforce pre-promotion noise gates.
"""

from __future__ import annotations

import json
import logging
import math
from collections import Counter
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from hecate_agent.core.atomic_write import atomic_write_text

from hecate_runner.config import Settings
from hecate_runner.elastic_backtest import ElasticBacktestProvider
from hecate_runner.execution.safe_gate import build_count_query, extract_count_from_result
from hecate_runner.lab_hits import discover_query_files
from hecate_runner.query_execution import (
    ProposedQuery,
    QueryProvider,
    QueryResult,
    get_provider,
    validate_guardrails,
)
from hecate_runner.workspace_paths import normalize_hunt_id, query_directory, workspace_path

log = logging.getLogger(__name__)

_DEFAULT_SAMPLE_LIMIT = 200
_MIN_CONCENTRATION_SAMPLES = 3
_CONCENTRATION_SHARE_THRESHOLD = 0.30


@dataclass
class EntityCount:
    """Frequent entity value observed in bounded backtest telemetry samples."""

    value: str
    count: int
    share: float

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class ExclusionSuggestion:
    """Human-reviewable exclusion proposal derived from concentrated backtest hits."""

    dimension: str
    field: str
    value: str
    sample_hits: int
    sample_share: float
    rationale: str
    proposal_only: bool = True

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class RuleBacktestResult:
    """Historical backtest measurement for a single native query file."""

    query_file: str
    provider: str
    window_days: int
    total_hits: int
    daily_hit_rate: float
    verdict: str  # "clean" | "noisy" | "error" | "dry_run" | "skipped"
    signal_tier: (
        str  # "zero_hits" | "low_volume" | "elevated_noise" | "error" | "dry_run" | "skipped"
    )
    count_truncated: bool = False
    sampled_events: int = 0
    top_hosts: list[EntityCount] = field(default_factory=list)
    top_users: list[EntityCount] = field(default_factory=list)
    top_processes: list[EntityCount] = field(default_factory=list)
    top_parent_processes: list[EntityCount] = field(default_factory=list)
    exclusion_suggestions: list[ExclusionSuggestion] = field(default_factory=list)
    detail: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "query_file": self.query_file,
            "provider": self.provider,
            "window_days": self.window_days,
            "total_hits": self.total_hits,
            "daily_hit_rate": self.daily_hit_rate,
            "verdict": self.verdict,
            "signal_tier": self.signal_tier,
            "count_truncated": self.count_truncated,
            "sampled_events": self.sampled_events,
            "top_hosts": [e.to_dict() for e in self.top_hosts],
            "top_users": [e.to_dict() for e in self.top_users],
            "top_processes": [e.to_dict() for e in self.top_processes],
            "top_parent_processes": [e.to_dict() for e in self.top_parent_processes],
            "exclusion_suggestions": [s.to_dict() for s in self.exclusion_suggestions],
            "detail": self.detail,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> RuleBacktestResult:
        def _entities(key: str) -> list[EntityCount]:
            return [
                EntityCount(
                    value=str(item.get("value") or ""),
                    count=int(item.get("count") or 0),
                    share=float(item.get("share") or 0.0),
                )
                for item in (data.get(key) or [])
                if isinstance(item, dict)
            ]

        suggestions = [
            ExclusionSuggestion(
                dimension=str(item.get("dimension") or ""),
                field=str(item.get("field") or ""),
                value=str(item.get("value") or ""),
                sample_hits=int(item.get("sample_hits") or 0),
                sample_share=float(item.get("sample_share") or 0.0),
                rationale=str(item.get("rationale") or ""),
                proposal_only=bool(item.get("proposal_only", True)),
            )
            for item in (data.get("exclusion_suggestions") or [])
            if isinstance(item, dict)
        ]
        return cls(
            query_file=str(data.get("query_file") or ""),
            provider=str(data.get("provider") or ""),
            window_days=int(data.get("window_days") or 7),
            total_hits=int(data.get("total_hits") or 0),
            daily_hit_rate=float(data.get("daily_hit_rate") or 0.0),
            verdict=str(data.get("verdict") or "error"),
            signal_tier=str(data.get("signal_tier") or "error"),
            count_truncated=bool(data.get("count_truncated", False)),
            sampled_events=int(data.get("sampled_events") or 0),
            top_hosts=_entities("top_hosts"),
            top_users=_entities("top_users"),
            top_processes=_entities("top_processes"),
            top_parent_processes=_entities("top_parent_processes"),
            exclusion_suggestions=suggestions,
            detail=str(data.get("detail") or ""),
        )


@dataclass
class HuntBacktestReport:
    """Aggregate historical backtest report for a threat hunt."""

    hunt_id: str
    provider: str
    window_days: int
    max_daily_hits: float
    verdict: str  # "clean" | "noisy" | "error" | "dry_run" | "no_queries" | "unconfigured"
    total_hits: int = 0
    max_rule_daily_hit_rate: float = 0.0
    queries_evaluated: int = 0
    executed_at: str = field(default_factory=lambda: datetime.now(UTC).isoformat())
    dry_run: bool = False
    detail: str = ""
    rules: list[RuleBacktestResult] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return self.verdict in {"clean", "dry_run"}

    def to_dict(self) -> dict[str, Any]:
        return {
            "hunt_id": self.hunt_id,
            "provider": self.provider,
            "window_days": self.window_days,
            "max_daily_hits": self.max_daily_hits,
            "verdict": self.verdict,
            "total_hits": self.total_hits,
            "max_rule_daily_hit_rate": self.max_rule_daily_hit_rate,
            "queries_evaluated": self.queries_evaluated,
            "executed_at": self.executed_at,
            "dry_run": self.dry_run,
            "detail": self.detail,
            "rules": [r.to_dict() for r in self.rules],
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any] | None) -> HuntBacktestReport | None:
        if not data or not isinstance(data, dict):
            return None
        rules = [
            RuleBacktestResult.from_dict(item)
            for item in (data.get("rules") or [])
            if isinstance(item, dict)
        ]
        return cls(
            hunt_id=str(data.get("hunt_id") or ""),
            provider=str(data.get("provider") or ""),
            window_days=int(data.get("window_days") or 7),
            max_daily_hits=float(data.get("max_daily_hits") or 25.0),
            verdict=str(data.get("verdict") or "error"),
            total_hits=int(data.get("total_hits") or 0),
            max_rule_daily_hit_rate=float(data.get("max_rule_daily_hit_rate") or 0.0),
            queries_evaluated=int(data.get("queries_evaluated") or 0),
            executed_at=str(data.get("executed_at") or ""),
            dry_run=bool(data.get("dry_run", False)),
            detail=str(data.get("detail") or ""),
            rules=rules,
        )


def backtest_report_path(workspace: Path, hunt_id: str) -> Path:
    """Canonical safe artifact path for persisted hunt backtests."""
    clean_id = normalize_hunt_id(hunt_id)
    return workspace_path(Path(workspace), ".hecate", "backtests", f"{clean_id}.json")


def save_backtest_report(workspace: Path, report: HuntBacktestReport) -> Path:
    """Persist a hunt backtest report atomically without mutating hunt markdown."""
    path = backtest_report_path(workspace, report.hunt_id)
    path.parent.mkdir(parents=True, exist_ok=True)
    atomic_write_text(path, json.dumps(report.to_dict(), indent=2, sort_keys=True) + "\n")
    return path


def load_backtest_report(workspace: Path, hunt_id: str) -> HuntBacktestReport | None:
    """Load a persisted hunt backtest report if present and readable."""
    try:
        path = backtest_report_path(workspace, hunt_id)
    except ValueError:
        return None
    if not path.is_file():
        return None
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    return HuntBacktestReport.from_dict(raw)


def _flatten_event_fields(event: dict[str, Any]) -> dict[str, Any]:
    """Flatten one level of nested ECS/SIEM event objects for entity lookup."""
    flat: dict[str, Any] = {}

    def _walk(prefix: str, obj: Any, depth: int = 0) -> None:
        if not isinstance(obj, dict) or depth > 3:
            return
        for key, value in obj.items():
            full_key = f"{prefix}.{key}" if prefix else str(key)
            if isinstance(value, dict):
                _walk(full_key, value, depth + 1)
            else:
                flat[full_key] = value
                if key not in flat:
                    flat[str(key)] = value

    source = event.get("_source")
    if isinstance(source, dict):
        _walk("", source)
    _walk("", event)
    return flat


def _extract_field(flat: dict[str, Any], candidates: tuple[str, ...]) -> tuple[str, str]:
    lower_map = {k.lower(): v for k, v in flat.items()}
    for candidate in candidates:
        val = flat.get(candidate)
        if val is None:
            val = lower_map.get(candidate.lower())
        if isinstance(val, list) and val:
            val = val[0]
        if candidate in {"host.id", "user.id"} and type(val) is int:
            return candidate, str(val)
        if isinstance(val, str) and val.strip():
            return candidate, val.strip()
    return "", ""


def _basename(value: str) -> str:
    if not value:
        return ""
    norm = value.replace("\\", "/")
    return norm.rsplit("/", 1)[-1] or value


def _summarize_entities(
    events: list[dict[str, Any]],
    *,
    top: int | None = 5,
) -> tuple[
    list[EntityCount],
    list[EntityCount],
    list[EntityCount],
    list[EntityCount],
    list[ExclusionSuggestion],
]:
    host_fields = (
        "host.name",
        "host.hostname",
        "Computer",
        "ComputerName",
        "DeviceName",
        "dest_host",
        "src_host",
        "host",
        "dvc",
    )
    user_fields = (
        "user.name",
        "user.target.name",
        "User",
        "TargetUserName",
        "SubjectUserName",
        "AccountName",
        "Account",
        "user",
    )
    proc_fields = (
        "process.name",
        "process.executable",
        "Image",
        "ProcessName",
        "InitiatingProcessFileName",
        "NewProcessName",
        "FileName",
        "image",
        "process",
    )
    parent_fields = (
        "process.parent.name",
        "process.parent.executable",
        "ParentImage",
        "ParentProcessName",
        "InitiatingProcessParentFileName",
        "parent_image",
        "parent_process",
    )

    # Identity and display are separate. A device can be renamed, and local
    # account IDs (including UID 0) can occur on many different devices.
    counts: dict[str, Counter[tuple[str, ...]]] = {
        "host": Counter(),
        "user": Counter(),
        "process": Counter(),
        "parent_process": Counter(),
    }
    labels: dict[tuple[str, ...], tuple[str, str]] = {}
    for match in events:
        members = match.get("events") if isinstance(match, dict) else None
        seen: set[tuple[str, ...]] = set()
        for ev in members if isinstance(members, list) else [match]:
            if not isinstance(ev, dict):
                continue
            flat = _flatten_event_fields(ev)
            host_field, host = _extract_field(flat, host_fields)
            _, host_id = _extract_field(flat, ("host.id",))
            _, user_id = _extract_field(flat, ("user.id",))
            host_key = ("host", "id", host_id) if host_id else ("host", "name", host)
            for dim, candidates in (
                ("host", host_fields),
                ("user", user_fields),
                ("process", proc_fields),
                ("parent_process", parent_fields),
            ):
                key: tuple[str, ...]
                if dim == "host":
                    key = host_key
                    field_name, value = host_field, host or host_id
                elif dim == "user" and user_id and (host_id or host):
                    key = ("user", "id", *host_key, user_id)
                    field_name, value = _extract_field(flat, candidates)
                    if not value:
                        value = f"{host or host_id}:{user_id}"
                else:
                    # Without a host, an ID alone cannot identify a local user.
                    field_name, value = _extract_field(flat, candidates)
                    if dim in {"process", "parent_process"}:
                        value = _basename(value)
                    key = (dim, "name", value)
                if not value:
                    continue
                # Upgrade an ID fallback even when another sequence step has
                # already counted this participant. Never propose a fallback.
                if key not in labels or not labels[key][0]:
                    labels[key] = field_name, value
                if key not in seen:
                    seen.add(key)
                    counts[dim][key] += 1

    total_samples = len(events)
    suggestions: list[ExclusionSuggestion] = []
    ranked: dict[str, list[EntityCount]] = {}
    for dim in ("user", "host", "parent_process", "process"):
        ranked[dim] = []
        proposed = False
        for key, count in counts[dim].most_common(top):
            field_name, value = labels[key]
            share = round(count / total_samples, 3)
            ranked[dim].append(EntityCount(value=value, count=count, share=share))
            if (
                not proposed
                and field_name
                and count >= _MIN_CONCENTRATION_SAMPLES
                and share >= _CONCENTRATION_SHARE_THRESHOLD
            ):
                suggestions.append(
                    ExclusionSuggestion(
                        dimension=dim,
                        field=field_name,
                        value=value,
                        sample_hits=count,
                        sample_share=share,
                        rationale=(
                            f"{value!r} accounts for {count}/{total_samples} "
                            f"({share:.0%}) sampled hits; verify benign admin/service activity before excluding."
                        ),
                        proposal_only=True,
                    )
                )
                proposed = True

    return ranked["host"], ranked["user"], ranked["process"], ranked["parent_process"], suggestions


def _classify_rule(
    total_hits: int,
    window_days: int,
    max_daily_hits: float,
    *,
    count_truncated: bool = False,
) -> tuple[float, str, str]:
    rate = round(total_hits / max(1, window_days), 2)
    if count_truncated or rate > max_daily_hits:
        return rate, "noisy", "elevated_noise"
    if total_hits == 0:
        return rate, "clean", "zero_hits"
    return rate, "clean", "low_volume"


def _run_rule_backtest(
    hunt_id: str,
    query_file: Path,
    provider: QueryProvider,
    *,
    days: int,
    max_daily_hits: float,
    sample_limit: int,
    max_limit: int,
    dry_run: bool,
    checked_text: str | None = None,
) -> RuleBacktestResult:
    try:
        # A report backtest must run exactly the bytes checked at review time.
        query_text = (
            checked_text
            if checked_text is not None
            else query_file.read_text(encoding="utf-8").strip()
        )
    except OSError as exc:
        return RuleBacktestResult(
            query_file=query_file.name,
            provider=provider.name,
            window_days=days,
            total_hits=0,
            daily_hit_rate=0.0,
            verdict="error",
            signal_tier="error",
            detail=f"could not read query file: {exc}",
        )

    if not query_text:
        return RuleBacktestResult(
            query_file=query_file.name,
            provider=provider.name,
            window_days=days,
            total_hits=0,
            daily_hit_rate=0.0,
            verdict="skipped",
            signal_tier="skipped",
            detail="empty query file",
        )

    base_query = ProposedQuery(
        hunt_id=hunt_id,
        data_source=f"backtest:{provider.name}",
        query_text=query_text,
        time_range_days=days,
        limit=sample_limit,
        justification=f"Historical production dry-run backtest for {hunt_id}",
    )
    violations = validate_guardrails(
        base_query, max_time_range_days=max(days, 7), max_limit=max_limit
    )
    if violations:
        return RuleBacktestResult(
            query_file=query_file.name,
            provider=provider.name,
            window_days=days,
            total_hits=0,
            daily_hit_rate=0.0,
            verdict="error",
            signal_tier="error",
            detail="Guardrail violation: " + "; ".join(violations),
        )

    if dry_run:
        return RuleBacktestResult(
            query_file=query_file.name,
            provider=provider.name,
            window_days=days,
            total_hits=0,
            daily_hit_rate=0.0,
            verdict="dry_run",
            signal_tier="dry_run",
            detail=f"Validated {days}d backtest query contract (dry-run)",
        )

    is_elastic = provider.name.strip().lower() in {"elastic", "elastic_eql"}
    events: list[dict[str, Any]] = []
    truncated = False

    if is_elastic:
        # Elasticsearch EQL `_eql/search` does not accept aggregate pipes and
        # bounds hit scanning by `size`; requesting `sample_limit` lets us detect
        # ceiling truncation (>= sample_limit hits -> noisy) and gather samples in one request.
        result = provider.execute(base_query)
        if not result.ok:
            return RuleBacktestResult(
                query_file=query_file.name,
                provider=provider.name,
                window_days=days,
                total_hits=0,
                daily_hit_rate=0.0,
                verdict="error",
                signal_tier=result.coverage if result.coverage != "unknown" else "error",
                detail=result.detail or "Elastic EQL backtest query failed",
            )
        events = list(result.events)
        total_hits = int(result.row_count)
        truncated = total_hits >= sample_limit
    else:
        count_query = ProposedQuery(
            hunt_id=hunt_id,
            data_source=f"backtest:{provider.name}",
            query_text=build_count_query(query_text, provider.name),
            time_range_days=days,
            limit=min(max_limit, _DEFAULT_SAMPLE_LIMIT),
            justification=f"COUNT-FIRST historical backtest for {hunt_id}",
        )
        count_res: QueryResult = provider.execute(count_query)
        if not count_res.ok:
            return RuleBacktestResult(
                query_file=query_file.name,
                provider=provider.name,
                window_days=days,
                total_hits=0,
                daily_hit_rate=0.0,
                verdict="error",
                signal_tier="error",
                detail=count_res.detail or "Count query failed",
            )
        total_hits = extract_count_from_result(count_res)
        if total_hits > 0:
            if provider.name == "mock" and count_res.events:
                events = list(count_res.events)
            else:
                sample_res = provider.execute(base_query)
                if sample_res.ok:
                    events = list(sample_res.events)

    rate, verdict, signal_tier = _classify_rule(
        total_hits, days, max_daily_hits, count_truncated=truncated
    )
    top_hosts, top_users, top_procs, top_parents, suggestions = _summarize_entities(
        events, top=None if checked_text is not None else 5
    )
    prefix = ">=" if truncated else ""
    detail = f"{prefix}{total_hits} hit(s) over {days}d ({rate}/day)"
    if suggestions:
        detail += f"; {len(suggestions)} exclusion proposal(s)"

    return RuleBacktestResult(
        query_file=query_file.name,
        provider=provider.name,
        window_days=days,
        total_hits=total_hits,
        daily_hit_rate=rate,
        verdict=verdict,
        signal_tier=signal_tier,
        count_truncated=truncated,
        sampled_events=len(events),
        top_hosts=top_hosts,
        top_users=top_users,
        top_processes=top_procs,
        top_parent_processes=top_parents,
        exclusion_suggestions=suggestions,
        detail=detail,
    )


def backtest_hunt(
    hunt_id: str,
    workspace: Path,
    *,
    settings: Settings | None = None,
    provider: QueryProvider | None = None,
    provider_name: str | None = None,
    days: int | None = None,
    max_daily_hits: float | None = None,
    dry_run: bool = False,
    save: bool = True,
    allow_mock: bool = False,
) -> HuntBacktestReport:
    """Execute bounded historical dry-run backtests across a hunt's native queries."""
    cfg = settings or Settings(hecate_workspace=workspace)
    clean_id = normalize_hunt_id(hunt_id)
    window_days = max(1, min(int(days if days is not None else cfg.backtest_default_days), 90))
    threshold = float(max_daily_hits if max_daily_hits is not None else cfg.backtest_max_daily_hits)
    resolved_name = (
        (provider.name if provider is not None else (provider_name or cfg.query_provider))
        .strip()
        .lower()
    )

    if resolved_name == "mock" and provider is None and not allow_mock:
        return HuntBacktestReport(
            hunt_id=clean_id,
            provider="mock",
            window_days=window_days,
            max_daily_hits=threshold,
            verdict="error",
            dry_run=dry_run,
            detail="mock query provider is forbidden without explicit --provider mock or --dry-run",
        )

    max_limit = int(cfg.max_query_limit)
    sample_limit = min(
        max_limit, max(_DEFAULT_SAMPLE_LIMIT, math.ceil(threshold * window_days) + 1)
    )

    if provider is None:
        if resolved_name in {"elastic", "elastic_eql"}:
            provider = ElasticBacktestProvider(
                workspace=workspace,
                max_time_range_days=window_days,
                max_limit=max_limit,
                env_overrides=cfg.query_provider_env(),
            )
        elif resolved_name == "mock":
            provider = get_provider("mock")
        else:
            try:
                provider = get_provider(
                    resolved_name,
                    hecate_bin=cfg.hecate_bin_resolved,
                    workspace=workspace,
                    max_time_range_days=max(window_days, cfg.max_query_time_range_days),
                    max_limit=max_limit,
                    env_overrides=cfg.query_provider_env(),
                )
            except ValueError as exc:
                return HuntBacktestReport(
                    hunt_id=clean_id,
                    provider=resolved_name or "unknown",
                    window_days=window_days,
                    max_daily_hits=threshold,
                    verdict="unconfigured",
                    dry_run=dry_run,
                    detail=str(exc),
                )

    if not dry_run:
        config_errors = provider.configuration_errors()
        if config_errors:
            return HuntBacktestReport(
                hunt_id=clean_id,
                provider=provider.name,
                window_days=window_days,
                max_daily_hits=threshold,
                verdict="unconfigured",
                dry_run=False,
                detail="; ".join(config_errors),
            )

    query_dir = query_directory(Path(workspace), clean_id)
    query_files = discover_query_files(query_dir, provider.name)
    if not query_files:
        report = HuntBacktestReport(
            hunt_id=clean_id,
            provider=provider.name,
            window_days=window_days,
            max_daily_hits=threshold,
            verdict="no_queries",
            dry_run=dry_run,
            detail=f"no native query files for {provider.name} in queries/{clean_id}",
        )
        if save and not dry_run:
            save_backtest_report(Path(workspace), report)
        return report

    rule_results = [
        _run_rule_backtest(
            clean_id,
            q_file,
            provider,
            days=window_days,
            max_daily_hits=threshold,
            sample_limit=sample_limit,
            max_limit=max_limit,
            dry_run=dry_run,
        )
        for q_file in query_files
    ]
    evaluated = [r for r in rule_results if r.verdict != "skipped"]
    if not evaluated:
        verdict = "no_queries"
        detail = "all query files were empty"
    elif dry_run:
        errored = [r for r in evaluated if r.verdict == "error"]
        verdict = "error" if errored else "dry_run"
        detail = errored[0].detail if errored else f"validated {len(evaluated)} query file(s)"
    elif any(r.verdict == "error" for r in evaluated):
        verdict = "error"
        first_err = next(r for r in evaluated if r.verdict == "error")
        detail = first_err.detail or "one or more backtest queries failed"
    elif any(r.verdict == "noisy" for r in evaluated):
        verdict = "noisy"
        max_rate = max(r.daily_hit_rate for r in evaluated)
        detail = f"noise threshold exceeded (max {max_rate}/day > {threshold}/day limit)"
    else:
        verdict = "clean"
        total = sum(r.total_hits for r in evaluated)
        detail = f"{len(evaluated)} rule(s) clean ({total} total hits over {window_days}d)"

    report = HuntBacktestReport(
        hunt_id=clean_id,
        provider=provider.name,
        window_days=window_days,
        max_daily_hits=threshold,
        verdict=verdict,
        total_hits=sum(r.total_hits for r in evaluated),
        max_rule_daily_hit_rate=max((r.daily_hit_rate for r in evaluated), default=0.0),
        queries_evaluated=len(evaluated),
        dry_run=dry_run,
        detail=detail,
        rules=rule_results,
    )
    if save and not dry_run:
        save_backtest_report(Path(workspace), report)
    return report


def format_backtest_slack_summary(workspace: Path, hunt_id: str) -> str:
    """Return a concise Slack mrkdwn line for a cached backtest, or empty if absent."""
    report = load_backtest_report(Path(workspace), hunt_id)
    if report is None:
        return ""
    verdict = report.verdict.lower()
    if verdict == "clean":
        return (
            f"*Backtest:* ✅ `clean` ({report.total_hits} hits / {report.window_days}d · "
            f"max {report.max_rule_daily_hit_rate}/d)"
        )
    if verdict == "noisy":
        return (
            f"*Backtest:* ⚠️ `noisy` (max {report.max_rule_daily_hit_rate}/d > "
            f"{report.max_daily_hits}/d gate)"
        )
    if verdict == "error":
        return f"*Backtest:* ❌ `error` ({report.detail})"
    return f"*Backtest:* `{verdict}` ({report.detail})"


def render_backtest_markdown(reports: list[HuntBacktestReport]) -> str:
    """Render one or more backtest reports as GitHub Flavored Markdown."""
    lines = [
        "# Hecate Production Dry-Run Backtest Report",
        "",
        "| Hunt ID | Provider | Window | Queries | Total Hits | Max Hits/Day | Verdict | Detail |",
        "| :--- | :--- | ---: | ---: | ---: | ---: | :--- | :--- |",
    ]
    for rep in reports:
        lines.append(
            f"| `{rep.hunt_id}` | `{rep.provider}` | {rep.window_days}d | "
            f"{rep.queries_evaluated} | {rep.total_hits} | {rep.max_rule_daily_hit_rate} | "
            f"`{rep.verdict}` | {rep.detail} |"
        )
    lines.append("")
    for rep in reports:
        proposals = [(r.query_file, sug) for r in rep.rules for sug in r.exclusion_suggestions]
        if not proposals:
            continue
        lines.append(f"## Exclusion Proposals ({rep.hunt_id})")
        for q_file, sug in proposals:
            lines.append(
                f"- `{q_file}` — `{sug.field} != {sug.value!r}` "
                f"({sug.sample_hits} hits, {sug.sample_share:.0%} of sample): {sug.rationale}"
            )
        lines.append("")
    return "\n".join(lines)
