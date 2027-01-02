"""Report-specific coverage checks and private output for Runner backtest."""

from __future__ import annotations

import json
import math
import re
from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import uuid4

import typer
from hecate_agent.core.report_hunts import used_fields

from hecate_runner.backtest import _flatten_event_fields, _run_rule_backtest
from hecate_runner.commands.report_pack import approved_report_hunt
from hecate_runner.config import Settings
from hecate_runner.elastic_backtest import ElasticBacktestProvider, IncompleteSearchError
from hecate_runner.generated_queries import RECORD
from hecate_runner.query_execution import ProposedQuery, QueryResult
from hecate_runner.report_lab import field_type
from hecate_runner.workspace_paths import (
    list_query_hunt_ids,
    normalize_hunt_id,
    query_directory,
    workspace_path,
    write_unique_artifact,
)

_LITERAL = re.compile(r'"""[\s\S]*?"""|"(?:\\.|[^"\\])*"')
_KIND = re.compile(
    r"\b(event\.(?:category|dataset|module|type|action|code|provider)|host\.os\.type|winlog\.channel)\s*(==|:|in~?)\s*\(?\s*(\$\d+(?:\s*,\s*\$\d+)*)\s*\)?",
    re.I,
)


def _scope(expr: str, values: list[str], depth: int = 0) -> dict[str, Any] | None:
    """Retain only necessary event-kind conditions, respecting EQL boolean grouping."""
    if depth > 32:
        raise ValueError("Scope too deep")
    expr = expr.strip()
    level = 0
    ops: dict[str, list[re.Match[str]]] = {"and": [], "or": []}
    for token in re.finditer(r"\(|\)|\b(?:and|or)\b", expr, re.I):
        if token[0] == "(":
            level += 1
        elif token[0] == ")":
            level -= 1
        elif level == 0:
            ops[token[0].lower()].append(token)
    for op in ("or", "and"):
        if not ops[op]:
            continue
        pieces = []
        start = 0
        for sep in ops[op]:
            pieces.append(expr[start : sep.start()])
            start = sep.end()
        pieces.append(expr[start:])
        clauses = [_scope(p, values, depth + 1) for p in pieces]
        if op == "or":
            # An unconstrained alternative makes the entire disjunction unconstrained.
            return (
                None
                if None in clauses
                else {"bool": {"should": clauses, "minimum_should_match": 1}}
            )
        required = [c for c in clauses if c]
        return {"bool": {"filter": required}} if required else None
    if expr.startswith("(") and expr.endswith(")"):
        return _scope(expr[1:-1], values, depth + 1)
    item = _KIND.fullmatch(expr)
    if not item:
        return None
    options = [values[int(i)] for i in re.findall(r"\d+", item[3])]
    if any("*" in v or "?" in v or "\\" in v for v in options):
        return None
    if item[2].lower() in (":", "in~"):
        return {
            "bool": {
                "should": [
                    {"term": {item[1]: {"value": v, "case_insensitive": True}}} for v in options
                ],
                "minimum_should_match": 1,
            }
        }
    return {"terms": {item[1]: options}}


def event_filters(text: str) -> list[tuple[dict[str, Any], ...]]:
    """Probe event kinds, never the indicators. Mask strings before looking for EQL steps."""
    literals: list[str] = []

    def mask(m: re.Match[str]) -> str:
        literals.append(m[0].strip('"'))
        return f"${len(literals) - 1}"

    if "$" in _LITERAL.sub("", text):
        raise ValueError("Unsupported field")
    masked = _LITERAL.sub(mask, text)
    if re.search(r"//|/\*|\x60|\$\d+\s+where|\|", masked):
        raise ValueError("Unsupported event scope")
    probes = []
    for match in re.finditer(
        r"(?:(?P<negative>!\s*|\buntil\s*)?\[\s*|^\s*)(\w+)\s+where\s+([^\]]+)", masked, re.I
    ):
        if match["negative"]:
            continue
        category, condition = match[2].lower(), match[3]
        filters: list[dict[str, Any]] = []
        if category != "any":
            filters.append({"term": {"event.category": category}})
        if scope := _scope(condition, literals):
            filters.append(scope)
        if not filters:
            raise ValueError("No positive event scope")
        probes.append(tuple(filters))
    if not 1 <= len(probes) <= 32:
        raise ValueError("Unsupported number of steps")
    return probes


def compatible(field: str, types: dict[str, Any], timestamp: str) -> bool:
    expected = "date" if field == timestamp else field_type(field)
    accepted = {
        "keyword": {"keyword", "wildcard", "constant_keyword"},
        "long": {"long", "integer", "short", "byte"},
        "date": {"date"},
    }.get(expected, {expected})
    return bool(types) and all(
        kind in accepted
        and spec.get("searchable") is True
        and not spec.get("non_searchable_indices")
        for kind, spec in types.items()
    )


class ReportProvider(ElasticBacktestProvider):
    preview: list[Any] | None = None
    window: dict[str, str] | None = None

    @staticmethod
    def _window(query: ProposedQuery) -> tuple[datetime, datetime]:
        end = datetime.fromisoformat(query.proposed_at)
        return end - timedelta(days=query.time_range_days), end

    def _search(self, query: ProposedQuery) -> QueryResult:
        start, end = self._window(query)
        self.window = {"gte": start.isoformat(), "lt": end.isoformat()}
        try:
            probes = event_filters(query.query_text)
        except ValueError:
            return QueryResult(
                "error",
                self.name,
                coverage="cannot run",
                detail="Could not establish the required event kinds.",
            )
        timestamp = self._environment().get("ELASTIC_TIMESTAMP_FIELD", "@timestamp")
        fields = used_fields(query.query_text) | {timestamp}
        if any("event.category" in f.get("term", {}) for probe in probes for f in probe):
            fields.add("event.category")
        caps = self._post("_field_caps", query, fields=tuple(sorted(fields)))["fields"]
        missing = [f for f in sorted(fields) if not compatible(f, caps.get(f, {}), timestamp)]
        if missing:
            return QueryResult(
                "error",
                self.name,
                coverage="cannot run",
                detail="Missing, unsearchable or incompatible fields: " + ", ".join(missing),
            )
        seen_probes: set[str] = set()
        for n, probe in enumerate(probes, 1):
            probe_key = json.dumps(probe, sort_keys=True)
            if probe_key in seen_probes:
                continue
            seen_probes.add(probe_key)
            data = self._post("_search", query, filters=probe)
            if data.get("timed_out") is not False or data.get("_shards", {}).get("failed") != 0:
                raise IncompleteSearchError
            total = data["hits"]["total"]
            if total["value"] == 0:
                if total["relation"] != "eq":
                    raise IncompleteSearchError
                return QueryResult(
                    "error",
                    self.name,
                    coverage="no data",
                    detail=f"No events of the required kind for step {n}.",
                )
        result = super()._search(query)
        if self.preview is not None:
            for row in result.events[:3]:
                self.preview.append([_event(e) for e in row.get("events", [row])])
        return result


def _event(event: dict[str, Any]) -> dict[str, Any]:
    flat = _flatten_event_fields(event)
    keys = (
        "@timestamp",
        "event.category",
        "event.type",
        "event.action",
        "host.id",
        "host.name",
        "user.id",
        "user.name",
        "process.name",
        "file.name",
    )
    preview = {k: flat[k] for k in keys if k in flat and isinstance(flat[k], (str, int))}
    for entity in ("host", "user"):
        if preview.get(f"{entity}.name"):
            preview.pop(f"{entity}.id", None)
    return preview


def _one(
    provider: ReportProvider, settings: Settings, hid: str, days: int, threshold: float, limit: int
) -> dict[str, Any]:
    """Return just the aggregate. Never persist the ordinary deployment noise report."""
    root = settings.hecate_workspace
    item: dict[str, Any] = {"hunt_id": hid, "status": "cannot run"}
    try:
        hunt = approved_report_hunt(root, hid)
        path = query_directory(root, hid) / "hunt.eql"
    except (OSError, ValueError, TypeError, KeyError, AttributeError):
        return item | {"detail": "Check analyst approval, evidence, query digest and passed lab."}
    item.update(query_sha256=hunt["query_sha256"], report_sha256=hunt["report_sha256"])
    if provider.configuration_errors():
        return item | {"detail": "Check Elastic URL, API key and index configuration."}
    rule = _run_rule_backtest(
        hid,
        path,
        provider,
        days=days,
        max_daily_hits=threshold,
        sample_limit=limit,
        max_limit=settings.max_query_limit,
        dry_run=False,
        checked_text=hunt["query"],
    )
    item["window"] = provider.window
    if rule.verdict == "error":
        # Keep provider diagnostics without introducing extra report outcomes.
        status = {
            "missing_source": "cannot run",
            "missing_fields": "cannot run",
            "cannot run": "cannot run",
            "no data": "no data",
            "incomplete": "incomplete",
        }.get(rule.signal_tier, "error")
        return item | {"status": status, "detail": rule.detail}
    status = "matches" if rule.total_hits else "no matches"
    detail = f"{rule.daily_hit_rate}/day over {days}d"
    if rule.count_truncated:
        # Compare the lower bound before rounding the daily rate for display.
        if rule.total_hits / days > threshold:
            status = "too noisy"
            detail = (
                f"Result limit reached. Matches over {days}d already exceed {threshold}/day. "
                "The actual count may be higher."
            )
        else:
            status = "incomplete"
            detail = "Result limit reached."
    elif rule.verdict == "noisy":
        status = "too noisy"
        detail += f" exceeds {threshold}/day"
    return item | {
        "status": status,
        "matches": rule.total_hits,
        "hosts": len(rule.top_hosts),
        "accounts": len(rule.top_users),
        "lower_bound": rule.count_truncated,
        "detail": detail,
    }


def _summary(item: dict[str, Any]) -> str:
    counts = ""
    if "matches" in item:
        prefix = ">=" if item["lower_bound"] else "="
        counts = (
            f" | matches{prefix}{item['matches']} hosts={item['hosts']} accounts={item['accounts']}"
        )
    return f"{item['hunt_id']} | {item['status']}{counts} | {item['detail']}"


def run_reports(
    settings: Settings,
    selection: str,
    days: int | None,
    threshold: float | None,
    limit: int | None,
    timeout: int,
    show_events: bool,
) -> None:
    root = settings.hecate_workspace
    days = settings.backtest_default_days if days is None else days
    threshold = settings.backtest_max_daily_hits if threshold is None else threshold
    limit = min(settings.max_query_limit, 200) if limit is None else limit
    if (
        days > settings.max_query_time_range_days
        or limit > settings.max_query_limit
        or not math.isfinite(threshold)
    ):
        raise typer.BadParameter("Window or result limit exceeds configured guardrails.")
    try:
        if selection.lower() == "all":
            ids = [
                hid
                for hid in list_query_hunt_ids(root / "queries")
                if (query_directory(root, hid) / RECORD).is_file()
            ]
        else:
            ids = list(dict.fromkeys(normalize_hunt_id(hid) for hid in selection.split(",")))
        if not ids:
            raise ValueError
    except ValueError:
        raise typer.BadParameter("Select report hunt IDs or all.") from None
    results = []
    for hid in ids:
        # No shared mutable state between hunts or overlapping requests.
        provider = ReportProvider(
            workspace=root,
            env_overrides=settings.query_provider_env(),
            max_time_range_days=settings.max_query_time_range_days,
            max_limit=settings.max_query_limit,
            timeout_sec=timeout,
        )
        provider.preview = [] if show_events else None
        item = _one(provider, settings, hid, days, threshold, limit)
        results.append(item)
        typer.echo(_summary(item))
        if "matches" in item and provider.preview:
            key = provider._environment()["ELASTIC_API_KEY"]
            typer.echo(json.dumps(provider.preview).replace(key, "[redacted]"))
    name = f"{uuid4().hex}.json"
    try:
        path = workspace_path(root, ".hecate", "report-backtests", name)
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        write_unique_artifact(
            path,
            json.dumps(
                {
                    "at": datetime.now(UTC).isoformat(),
                    "days": days,
                    "max_daily_hits": threshold,
                    "limit": limit,
                    "timeout": timeout,
                    "results": results,
                },
                indent=2,
            )
            + "\n",
            root,
        )
    except (ValueError, OSError):
        typer.echo("Could not save private results.", err=True)
        raise typer.Exit(1) from None
    typer.echo(f"Saved .hecate/report-backtests/{name}")
    if any(r["status"] not in {"matches", "no matches"} for r in results):
        raise typer.Exit(1)
