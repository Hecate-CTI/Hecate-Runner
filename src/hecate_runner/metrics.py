"""Append-only per-cycle and per-stage runtime metrics."""

from __future__ import annotations

import json
import logging
import math
import os
import time
from collections import defaultdict
from collections.abc import Iterator, Mapping
from dataclasses import asdict, dataclass, field, is_dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, Literal

log = logging.getLogger(__name__)


def _optional_int(value: Any) -> int | None:
    return int(value) if value is not None else None


def _optional_float(value: Any) -> float | None:
    return float(value) if value is not None else None


@dataclass
class LLMUsage:
    """Provider usage reported by Core for one pipeline stage."""

    llm_calls: int | None = None
    max_input_tokens: int | None = None
    input_token_samples: int | None = None
    input_tokens: int | None = None
    output_tokens: int | None = None
    llm_duration_ms: int | None = None
    estimated_cost_usd: float | None = None
    models: list[str] = field(default_factory=list)

    def __post_init__(self) -> None:
        # A sum over only some requests cannot represent the stage's full input.
        # Older Core versions lack sample counts; preserve their nonzero totals.
        if self.llm_calls and (
            self.input_tokens == 0
            or (self.input_token_samples is not None and self.input_token_samples < self.llm_calls)
        ):
            self.input_tokens = None
            if self.output_tokens == 0:
                self.output_tokens = None

    @classmethod
    def from_metadata(cls, metadata: Mapping[str, Any]) -> LLMUsage:
        """Parse Core's additive usage fields, tolerating older Core versions."""
        models = metadata.get("models", metadata.get("llm_models", [])) or []
        if isinstance(models, str):
            models = [models]
        return cls(
            llm_calls=_optional_int(metadata.get("llm_calls")),
            max_input_tokens=_optional_int(metadata.get("max_input_tokens")),
            input_token_samples=_optional_int(metadata.get("input_token_samples")),
            input_tokens=_optional_int(metadata.get("input_tokens")),
            output_tokens=_optional_int(metadata.get("output_tokens")),
            llm_duration_ms=_optional_int(metadata.get("llm_duration_ms")),
            estimated_cost_usd=_optional_float(
                metadata.get("estimated_cost_usd", metadata.get("total_cost_usd"))
            ),
            models=[str(model) for model in models],
        )


@dataclass
class StageMetric:
    stage: str
    duration_ms: int
    status: str = "ok"
    llm_calls: int | None = None
    max_input_tokens: int | None = None
    input_token_samples: int | None = None
    input_tokens: int | None = None
    output_tokens: int | None = None
    llm_duration_ms: int | None = None
    estimated_cost_usd: float | None = None
    models: list[str] = field(default_factory=list)
    details: dict[str, Any] = field(default_factory=dict)

    def apply_usage(self, usage: LLMUsage | None) -> None:
        if usage is None:
            return
        self.llm_calls = usage.llm_calls
        self.max_input_tokens = usage.max_input_tokens
        self.input_token_samples = usage.input_token_samples
        self.input_tokens = usage.input_tokens
        self.output_tokens = usage.output_tokens
        self.llm_duration_ms = usage.llm_duration_ms
        self.estimated_cost_usd = usage.estimated_cost_usd
        self.models = usage.models


class StageMeasurement:
    """Context manager that records wall latency even when a stage fails."""

    def __init__(self, owner: CycleMetrics, stage: str):
        self.owner = owner
        self.stage = stage
        self.started = time.monotonic()
        self.status = "ok"
        self.usage: LLMUsage | None = None
        self.details: dict[str, Any] = {}

    def __enter__(self) -> StageMeasurement:
        return self

    def __exit__(self, exc_type: Any, exc: Any, traceback: Any) -> Literal[False]:
        if exc is not None:
            self.status = "error"
            if self.usage is None:
                self.usage = getattr(exc, "usage", None)
        usage_kwargs = (
            asdict(self.usage) if (self.usage is not None and is_dataclass(self.usage)) else {}
        )
        self.owner._record(
            StageMetric(
                stage=self.stage,
                duration_ms=max(0, round((time.monotonic() - self.started) * 1000)),
                status=self.status,
                details=self.details,
                **usage_kwargs,
            )
        )
        if self.usage is not None and is_dataclass(self.usage):
            usage = self.usage
            log.info(
                "LLM stage usage: stage=%s calls=%s reported_input_tokens=%s reported_output_tokens=%s "
                "max_reported_prompt_tokens=%s input_token_samples=%s models=%s",
                self.stage,
                usage.llm_calls,
                usage.input_tokens if usage.input_tokens is not None else "unavailable",
                usage.output_tokens if usage.output_tokens is not None else "unavailable",
                usage.max_input_tokens if usage.max_input_tokens is not None else "unavailable",
                usage.input_token_samples
                if usage.input_token_samples is not None
                else "unavailable",
                ",".join(usage.models) or "unavailable",
            )
        return False

    def set_usage(self, usage: LLMUsage | None) -> None:
        self.usage = usage

    def set_status(self, status: str) -> None:
        self.status = status


@dataclass(frozen=True)
class GenerationReport:
    """Delivery of query artifacts is distinct from saving a planning document."""

    status: str
    queries: int = 0
    rejected: int = 0
    replayed: int = 0
    matched: int = 0
    holdout_passed: int = 0
    holdout_failed: int = 0
    reason: str = ""
    sequences: int = 0
    gaps: int = 0
    release_eligible: bool = field(default=False, init=False)

    @property
    def summary(self) -> str:
        reason = f" ({self.reason})" if self.reason else ""
        return (
            f"Generation {self.status}{reason} | native rules {self.queries} | sequences {self.sequences} | gaps {self.gaps} | "
            f"{self.rejected} rejected | synthetic replay {self.matched}/{self.replayed} matched | "
            f"holdout {self.holdout_passed} passed, {self.holdout_failed} failed | release blocked"
        )


class CycleMetrics:
    """Metrics accumulated for one Runner cycle."""

    def __init__(self, cycle_id: str):
        self.cycle_id = cycle_id
        self.started_at = datetime.now(UTC)
        self._started = time.monotonic()
        self.source = "unknown"
        self.source_id = ""
        self._stages: list[StageMetric] = []
        self.sigma_rules_produced = 0
        self.generation: GenerationReport | None = None

    def measure(self, stage: str) -> StageMeasurement:
        return StageMeasurement(self, stage)

    def set_source(self, source: str, source_id: str = "") -> None:
        self.source = source or "unknown"
        self.source_id = source_id or ""

    def _record(self, metric: StageMetric) -> None:
        self._stages.append(metric)

    def to_record(
        self,
        *,
        outcome: str,
        hunt_id: str | None = None,
        research_id: str | None = None,
    ) -> dict[str, Any]:
        duration_ms = max(0, round((time.monotonic() - self._started) * 1000))
        stages = [asdict(metric) for metric in self._stages]
        stages.append(asdict(StageMetric(stage="cycle", duration_ms=duration_ms)))
        return {
            "schema_version": 2,
            **({"generation": asdict(self.generation)} if self.generation else {}),
            "sigma_rules_produced": self.sigma_rules_produced,
            "cycle_id": self.cycle_id,
            "started_at": self.started_at.isoformat(),
            "source": self.source,
            "source_id": self.source_id,
            "outcome": outcome,
            "hunt_id": hunt_id,
            "research_id": research_id,
            "duration_ms": duration_ms,
            "stages": stages,
        }


def _metric_count(value: Any) -> int:
    """Accept legacy integer strings, never negative, fractional or boolean counts."""
    if isinstance(value, bool) or not isinstance(value, (int, float, str)):
        raise ValueError("Metric counts must be nonnegative integers")
    if isinstance(value, float) and (not math.isfinite(value) or not value.is_integer()):
        raise ValueError("Metric counts must be nonnegative integers")
    count = int(value)
    if count < 0:
        raise ValueError("Metric counts must be nonnegative integers")
    return count


def _window_start(now: datetime, days: int) -> datetime:
    if isinstance(days, bool) or not isinstance(days, int) or days < 1:
        raise ValueError("days must be positive integers")
    try:
        return now - timedelta(days=days)
    except OverflowError as exc:
        raise ValueError("days exceeds the supported datetime range") from exc


def _rounded_average(total: int, count: int) -> int:
    """Round ties to even without overflowing or losing precision through a float."""
    whole, remainder = divmod(total, count)
    return whole + int(2 * remainder > count or (2 * remainder == count and whole % 2 == 1))


def _cycle_stages(record: Mapping[str, Any]) -> dict[str, dict[str, Any]]:
    """Validate and coalesce repeated measurements so averages remain per cycle."""
    cycle_stages: dict[str, dict[str, Any]] = {}
    stages = record.get("stages", [])
    if not isinstance(stages, list):
        raise TypeError("metrics stages must be a list")
    for item in stages:
        if not isinstance(item, dict):
            raise TypeError("metrics stage must be an object")
        name = str(item.get("stage") or "unknown")
        combined = cycle_stages.setdefault(
            name,
            {
                "duration_ms": 0,
                "usage_known": False,
                "known_fields": set(),
                "missing_fields": set(),
                "max_input_tokens": None,
                "input_token_samples": None,
                "llm_calls": 0,
                "input_tokens": 0,
                "output_tokens": 0,
                "llm_duration_ms": 0,
                "estimated_cost_usd": 0.0,
                "cost_known": False,
                "unpriced": False,
                "models": set(),
                "errors": 0,
            },
        )
        peak = item.get("max_input_tokens")
        if peak is not None:
            combined["max_input_tokens"] = max(
                combined["max_input_tokens"] or 0, _metric_count(peak)
            )
        samples = item.get("input_token_samples")
        if samples is not None:
            combined["input_token_samples"] = (
                combined["input_token_samples"] or 0
            ) + _metric_count(samples)
        duration = item.get("duration_ms")
        combined["duration_ms"] += _metric_count(duration) if duration is not None else 0
        calls = item.get("llm_calls")
        known_zero_calls = calls is not None and _metric_count(calls) == 0
        for field_name in (
            "llm_calls",
            "input_tokens",
            "output_tokens",
            "llm_duration_ms",
        ):
            value = item.get(field_name)
            if value is not None:
                combined[field_name] += _metric_count(value)
                combined["usage_known"] = True
                combined["known_fields"].add(field_name)
            elif known_zero_calls:
                combined["usage_known"] = True
                combined["known_fields"].add(field_name)
            elif any(
                item.get(name) is not None
                for name in (
                    "llm_calls",
                    "input_tokens",
                    "output_tokens",
                    "llm_duration_ms",
                )
            ) or name in {"research", "hypothesis_generation", "sigma_generation"}:
                combined["missing_fields"].add(field_name)
        cost = item.get("estimated_cost_usd")
        if cost is not None:
            if isinstance(cost, bool) or not isinstance(cost, (int, float, str)):
                raise ValueError("Metric costs must be finite and nonnegative")
            cost = float(cost)
            if not math.isfinite(cost) or cost < 0:
                raise ValueError("Metric costs must be finite and nonnegative")
            combined["estimated_cost_usd"] += cost
            if not math.isfinite(combined["estimated_cost_usd"]):
                raise ValueError("Metric costs overflowed")
            combined["cost_known"] = True
        has_usage = any(
            _metric_count(item[field_name])
            for field_name in ("llm_calls", "input_tokens", "output_tokens")
            if item.get(field_name) is not None
        )
        if cost is None and (
            has_usage
            or (not known_zero_calls and item.get("models"))
            or (calls is None and name in {"research", "hypothesis_generation", "sigma_generation"})
        ):
            combined["unpriced"] = True
        models = item.get("models")
        if models is None:
            models = []
        elif isinstance(models, str):
            models = [models] if models else []
        if not isinstance(models, list):
            log.warning("Ignoring malformed model names in stage metrics")
            models = []
        elif any(not isinstance(model, str) for model in models):
            log.warning("Ignoring malformed model names in stage metrics")
            models = [model for model in models if isinstance(model, str)]
        combined["models"].update(models)
        combined["errors"] += int(item.get("status") in {"error", "partial"})

    return cycle_stages


class _StageTotals:
    """Incremental stage/source totals shared by aggregate and summary reports."""

    def __init__(self) -> None:
        self._totals: dict[tuple[str, str], dict[str, Any]] = defaultdict(
            lambda: {
                "cycles": 0,
                "duration_ms": 0,
                "usage_samples": 0,
                "known_fields": set(),
                "missing_fields": set(),
                "max_input_tokens": None,
                "input_token_samples": None,
                "llm_calls": 0,
                "input_tokens": 0,
                "output_tokens": 0,
                "llm_duration_ms": 0,
                "estimated_cost_usd": 0.0,
                "cost_samples": 0,
                "cost_overflow": False,
                "unpriced_samples": 0,
                "models": set(),
                "errors": 0,
            }
        )

    def add(self, cycle_stages: dict[str, dict[str, Any]], record_source: str) -> None:
        for stage_name, stage in cycle_stages.items():
            aggregate = self._totals[(stage_name, record_source)]
            if stage["max_input_tokens"] is not None:
                aggregate["max_input_tokens"] = max(
                    aggregate["max_input_tokens"] or 0, stage["max_input_tokens"]
                )
            if stage["input_token_samples"] is not None:
                aggregate["input_token_samples"] = (aggregate["input_token_samples"] or 0) + stage[
                    "input_token_samples"
                ]
            aggregate["cycles"] += 1
            aggregate["duration_ms"] += stage["duration_ms"]
            aggregate["usage_samples"] += int(stage["usage_known"])
            aggregate["known_fields"].update(stage["known_fields"])
            aggregate["missing_fields"].update(stage["missing_fields"])
            for field_name in (
                "llm_calls",
                "input_tokens",
                "output_tokens",
                "llm_duration_ms",
            ):
                aggregate[field_name] += stage[field_name]
            if stage["cost_known"]:
                aggregate["estimated_cost_usd"] += stage["estimated_cost_usd"]
                if not math.isfinite(aggregate["estimated_cost_usd"]):
                    aggregate["estimated_cost_usd"] = 0.0
                    aggregate["cost_overflow"] = True
                aggregate["cost_samples"] += 1
            if stage["unpriced"]:
                aggregate["unpriced_samples"] += 1
            aggregate["models"].update(stage["models"])
            aggregate["errors"] += stage["errors"]

    def rows(self, *, round_cost: bool = True) -> list[dict[str, Any]]:
        rows = []
        for (stage_name, record_source), values in self._totals.items():
            count = values["cycles"]
            rows.append(
                {
                    "max_input_tokens": values["max_input_tokens"],
                    "input_token_samples": values["input_token_samples"],
                    "stage": stage_name,
                    "source": record_source,
                    "cycles": count,
                    "avg_duration_ms": _rounded_average(values["duration_ms"], count),
                    "total_duration_ms": values["duration_ms"],
                    "llm_calls": values["llm_calls"]
                    if "llm_calls" in values["known_fields"]
                    and "llm_calls" not in values["missing_fields"]
                    else None,
                    "input_tokens": values["input_tokens"]
                    if "input_tokens" in values["known_fields"]
                    and "input_tokens" not in values["missing_fields"]
                    else None,
                    "output_tokens": values["output_tokens"]
                    if "output_tokens" in values["known_fields"]
                    and "output_tokens" not in values["missing_fields"]
                    else None,
                    "llm_duration_ms": values["llm_duration_ms"]
                    if "llm_duration_ms" in values["known_fields"]
                    and "llm_duration_ms" not in values["missing_fields"]
                    else None,
                    "estimated_cost_usd": (
                        (
                            round(values["estimated_cost_usd"], 6)
                            if round_cost
                            else values["estimated_cost_usd"]
                        )
                        if values["cost_samples"] and not values["cost_overflow"]
                        else None
                    ),
                    "cost_samples": values["cost_samples"],
                    "unpriced_samples": values["unpriced_samples"] + int(values["cost_overflow"]),
                    "models": sorted(values["models"]),
                    "errors": values["errors"],
                }
            )
        return sorted(rows, key=lambda row: (row["source"], row["stage"]))


@dataclass
class _CycleCounts:
    completed_cycles: int = 0
    hunts: set[Any] = field(default_factory=set)
    rules: int = 0
    rules_known: bool = True
    drafts: set[Any] = field(default_factory=set)
    with_queries: set[Any] = field(default_factory=set)
    sources: set[str] = field(default_factory=set)

    def add(self, record: Mapping[str, Any]) -> None:
        self.completed_cycles += 1
        source = record.get("source")
        if source and source != "unknown":
            self.sources.add(str(source))
        if record.get("outcome") == "draft_created" and record.get("hunt_id"):
            hunt_id = record["hunt_id"]
            self.drafts.add(hunt_id)
            rules = record.get("sigma_rules_produced")
            if type(rules) is int and rules > 0:
                self.with_queries.add(hunt_id)
            # Legacy records do not distinguish an unmeasured cycle from a document-only draft.
            if "generation" not in record or hunt_id in self.with_queries:
                self.hunts.add(hunt_id)
            if type(rules) is int and rules >= 0:
                self.rules += rules
            else:
                self.rules_known = False


class MetricsStore:
    """Stores compact JSONL cycle records and aggregates them on demand."""

    def __init__(self, path: Path):
        self.path = path

    def append(self, record: Mapping[str, Any]) -> None:
        """Append one JSON object with a single O_APPEND write."""
        self.path.parent.mkdir(parents=True, exist_ok=True)
        payload = (json.dumps(record, separators=(",", ":"), allow_nan=False) + "\n").encode()
        fd = os.open(self.path, os.O_CREAT | os.O_APPEND | os.O_WRONLY, 0o600)
        try:
            offset = 0
            while offset < len(payload):
                written = os.write(fd, payload[offset:])
                if written <= 0:
                    raise OSError("Metrics history write made no progress")
                offset += written
        finally:
            os.close(fd)

    def _records(
        self, cutoff: datetime, *, until: datetime | None = None, source: str | None = None
    ) -> Iterator[tuple[datetime, dict[str, Any]]]:
        """Stream the history as it stood at open; concurrent appends wait for the next report."""
        if cutoff.tzinfo is None:
            cutoff = cutoff.replace(tzinfo=UTC)
        try:
            handle = self.path.open("rb")
        except FileNotFoundError:
            return
        with handle:
            remaining = os.fstat(handle.fileno()).st_size
            while remaining > 0:
                line = handle.readline(remaining)
                if not line:
                    raise OSError("Metrics history was truncated during the report")
                remaining -= len(line)
                try:
                    record = json.loads(line.decode("utf-8"))
                    if not isinstance(record, dict):
                        raise TypeError("metrics record must be an object")
                    timestamp = datetime.fromisoformat(record["started_at"])
                    if timestamp.tzinfo is None:
                        timestamp = timestamp.replace(tzinfo=UTC)
                    if timestamp < cutoff or (until is not None and timestamp > until):
                        continue
                    for name in ("hunt_id", "source", "outcome"):
                        if record.get(name) is not None and not isinstance(record[name], str):
                            raise TypeError(f"Metrics {name} must be a string")
                    if source and str(record.get("source") or "unknown").lower() != source.lower():
                        continue
                except (KeyError, TypeError, ValueError, AttributeError):
                    log.warning("Skipping malformed metrics line in %s", self.path)
                    continue
                yield timestamp, record

    def aggregate(
        self, *, days: int = 30, source: str | None = None, since: datetime | None = None
    ) -> list[dict[str, Any]]:
        """Summarize average stage latency and total LLM usage per source."""
        now = datetime.now(UTC)
        cutoff = since if since is not None else _window_start(now, days)
        totals = _StageTotals()
        try:
            for _, record in self._records(cutoff, until=now, source=source):
                try:
                    cycle_stages = _cycle_stages(record)
                except (KeyError, TypeError, ValueError, AttributeError, OverflowError):
                    log.warning("Skipping malformed stage metrics line in %s", self.path)
                    continue
                totals.add(cycle_stages, str(record.get("source") or "unknown"))
        except OSError as exc:
            log.warning("Could not read stage metrics %s (%s)", self.path, exc)
            return []
        return totals.rows()

    def summary(self, *, days: int = 7) -> dict[str, Any]:
        """Build cycle counts, stage totals and UTC daily spend in one history pass."""
        now = datetime.now(UTC)
        cutoff = _window_start(now, days)
        midnight = now.replace(hour=0, minute=0, second=0, microsecond=0)
        counts = _CycleCounts()
        totals, today = _StageTotals(), _StageTotals()
        available = True
        try:
            for timestamp, record in self._records(cutoff, until=now):
                counts.add(record)
                try:
                    cycle_stages = _cycle_stages(record)
                except (KeyError, TypeError, ValueError, AttributeError, OverflowError):
                    log.warning("Skipping malformed stage metrics line in %s", self.path)
                    continue
                record_source = str(record.get("source") or "unknown")
                totals.add(cycle_stages, record_source)
                if timestamp >= midnight:
                    today.add(cycle_stages, record_source)
        except OSError as exc:
            log.warning("Could not read cycle metrics %s (%s)", self.path, exc)
            # A failed read cannot establish complete counts or spend.
            counts = _CycleCounts()
            totals, today = _StageTotals(), _StageTotals()
            available = False
        result = self._summarize(
            days, counts, totals.rows(round_cost=False), today.rows(round_cost=False)
        )
        if not available:
            for name in (
                "completed_cycles",
                "hunts_completed",
                "drafts_saved",
                "drafts_with_queries",
                "sigma_rules_produced",
                "total_cost_usd",
                "spend_today_usd",
                "total_llm_calls",
                "total_input_tokens",
                "total_output_tokens",
            ):
                result[name] = None
        return result

    @staticmethod
    def _summarize(
        days: int,
        counts: _CycleCounts,
        aggregates: list[dict[str, Any]],
        today: list[dict[str, Any]],
    ) -> dict[str, Any]:
        def cost(rows: list[dict[str, Any]]) -> float | None:
            if any(row["unpriced_samples"] for row in rows):
                return None
            total = sum(row["estimated_cost_usd"] or 0.0 for row in rows)
            return round(total, 6) if math.isfinite(total) else None

        stages: dict[str, dict[str, Any]] = {}
        for a in aggregates:
            st = a["stage"]
            if st == "cycle":
                continue
            entry = stages.setdefault(
                st, {"calls": 0, "input_tokens": 0, "output_tokens": 0, "cost_usd": 0.0}
            )
            for name, usage_field in (
                ("calls", "llm_calls"),
                ("input_tokens", "input_tokens"),
                ("output_tokens", "output_tokens"),
            ):
                entry[name] += a[usage_field] or 0
            if a["unpriced_samples"] or entry["cost_usd"] is None:
                entry["cost_usd"] = None
            else:
                entry["cost_usd"] += a["estimated_cost_usd"] or 0.0
                if not math.isfinite(entry["cost_usd"]):
                    entry["cost_usd"] = None

        def usage_total(rows: list[dict[str, Any]], field: str) -> int | None:
            measured = [
                row
                for row in rows
                if row["llm_calls"] is not None
                or row["models"]
                or row["stage"] in {"research", "hypothesis_generation", "sigma_generation"}
            ]
            if any(row[field] is None and row["llm_calls"] != 0 for row in measured):
                return None
            return sum(row[field] or 0 for row in measured)

        for stage_name, entry in stages.items():
            rows = [row for row in aggregates if row["stage"] == stage_name]
            for destination, usage_field in (
                ("calls", "llm_calls"),
                ("input_tokens", "input_tokens"),
                ("output_tokens", "output_tokens"),
            ):
                entry[destination] = usage_total(rows, usage_field)
            if entry["cost_usd"] is not None:
                entry["cost_usd"] = round(entry["cost_usd"], 6)

        return {
            "window_days": days,
            "completed_cycles": counts.completed_cycles,
            "hunts_completed": len(counts.hunts),
            "drafts_saved": len(counts.drafts),
            "drafts_with_queries": len(counts.with_queries),
            "sigma_rules_produced": counts.rules if counts.rules_known else None,
            "total_cost_usd": cost(aggregates),
            "spend_today_usd": cost(today),
            "purple_team_pass_pct": None,
            "total_llm_calls": usage_total(aggregates, "llm_calls"),
            "total_input_tokens": usage_total(aggregates, "input_tokens"),
            "total_output_tokens": usage_total(aggregates, "output_tokens"),
            "active_sources": sorted(counts.sources),
            "stages": stages,
        }


def format_usd(value: float | None, precision: int = 2) -> str:
    """Render unpriced usage explicitly instead of implying zero spend."""
    return "Unavailable" if value is None else f"${value:.{precision}f}"


def format_count(value: int | None) -> str:
    return "Unavailable" if value is None else f"{value:,}"
