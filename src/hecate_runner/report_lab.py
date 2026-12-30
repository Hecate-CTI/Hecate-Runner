"""Run saved report hunts on one disposable Elastic node that has no network.

A pass means Elasticsearch accepted the exact saved query and ran it over an index holding
every field Hecate knows. It does not mean the hunt finds the activity: no event here is
meant to match.
"""

from __future__ import annotations

import json
import re
from datetime import UTC, datetime, timedelta
from typing import Any

from hecate_agent.core.field_inventory import FieldEntry, FieldInventory
from hecate_agent.core.report_hunts import elastic_fields

from hecate_runner.pack_lab import _create_index, _docker, _node, _request

INDEX = "report-hunts"
SCENARIO = "lab.scenario"
_BOOLEAN = {"file.code_signature.signed", "container.security_context.privileged"}
_INT_TYPES = frozenset({"long", "integer", "short", "byte", "unsigned_long"})
_FLOAT_TYPES = frozenset({"float", "double", "half_float", "scaled_float"})
_TEXT_TYPES = frozenset({"keyword", "constant_keyword", "wildcard", "text", "match_only_text"})
_DATE_TYPES = frozenset({"date", "date_nanos"})
_ALIAS_TARGET_RE = re.compile(r"(?:^|;\s*)alias for ([^\s;]+)")
_NEUTRAL: dict[str, Any] = {
    "ip": "10.0.0.1",
    "long": 0,
    "double": 0.0,
    "boolean": False,
    "date": "2026-01-01T00:00:00Z",
    "keyword": "hecate-lab",
}


def field_type(name: str) -> str:
    """The type the Elastic Common Schema gives a field. Event-log fields are all keywords."""
    if name == "@timestamp":
        return "date"
    if name in _BOOLEAN:
        return "boolean"
    if name.startswith("winlog."):
        return "keyword"
    if name.endswith(".ip"):
        return "ip"
    if name.endswith((".port", ".pid", ".status_code")):
        return "long"
    return "keyword"


def _es_field_spec(entry: FieldEntry) -> tuple[dict[str, Any], Any]:
    """Return ``(elastic_mapping_definition, neutral_event_value)`` for one field entry."""
    ftype = entry.type
    if ftype in _DATE_TYPES:
        return {"type": ftype}, _NEUTRAL["date"]
    if ftype == "ip":
        return {"type": "ip"}, _NEUTRAL["ip"]
    if ftype == "boolean":
        return {"type": "boolean"}, _NEUTRAL["boolean"]
    if ftype in _INT_TYPES:
        return {"type": ftype}, _NEUTRAL["long"]
    if ftype == "scaled_float":
        return {"type": "scaled_float", "scaling_factor": 100}, _NEUTRAL["double"]
    if ftype in _FLOAT_TYPES:
        return {"type": ftype}, _NEUTRAL["double"]
    if ftype == "constant_keyword":
        return {"type": "constant_keyword", "value": "hecate-lab"}, _NEUTRAL["keyword"]
    if ftype in _TEXT_TYPES:
        return {"type": ftype}, _NEUTRAL["keyword"]
    return {"type": "keyword"}, _NEUTRAL["keyword"]


def _inventory_mapping_and_event(
    inventory: FieldInventory,
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Build Elasticsearch ``properties`` and one neutral document from queryable fields."""
    queryable = sorted(inventory.queryable_fields())
    properties: dict[str, Any] = {}
    event: dict[str, Any] = {}
    multi_fields: list[tuple[str, FieldEntry]] = []
    aliases: list[tuple[str, FieldEntry]] = []

    for name in queryable:
        entry = inventory.fields[name]
        if entry.multi_field_of is not None:
            multi_fields.append((name, entry))
            continue
        if entry.type == "alias":
            aliases.append((name, entry))
            continue
        spec, neutral = _es_field_spec(entry)
        properties[name] = spec
        event[name] = neutral

    for name, entry in multi_fields:
        parent = entry.multi_field_of
        if parent is None or parent not in properties:
            continue
        prefix = f"{parent}."
        sub = name.removeprefix(prefix) if name.startswith(prefix) else name.rsplit(".", 1)[-1]
        spec, _ = _es_field_spec(entry)
        properties[parent].setdefault("fields", {})[sub] = spec

    for name, entry in aliases:
        match = _ALIAS_TARGET_RE.search(entry.notes)
        if not match:
            continue
        target = match.group(1)
        if target in properties:
            properties[name] = {"type": "alias", "path": target}

    return properties, event


def _search(cid: str, query: str, scenario: str = "") -> tuple[str, int]:
    """Why Elasticsearch refused the query, if it did, and how many times the query matched."""
    body: dict[str, Any] = {"query": query, "size": 10}
    if scenario:  # applied before the query, so a sequence cannot join two scenarios
        body["filter"] = {"term": {SCENARIO: scenario}}
    reply = _docker(
        "exec", "-i", cid,
        "curl", "-sS", "--noproxy", "*", "--max-time", "25", "-w", "\n%{http_code}",
        "-H", "Content-Type: application/json", "--data-binary", "@-",
        f"http://127.0.0.1:9200/{INDEX}/_eql/search",
        data=json.dumps(body),
    )  # fmt: skip
    text, _, status = reply.rpartition("\n")
    answer = json.loads(text)
    if status == "400":
        error = answer.get("error") or {}
        cause = (error.get("root_cause") or [error])[0]
        return " ".join(str(cause.get("reason") or "Elasticsearch refused the query").split())[
            :400
        ], 0
    if (
        status != "200"
        or answer.get("is_partial") is not False
        or answer.get("is_running") is not False
        or answer.get("timed_out")
        or answer.get("shard_failures")
    ):
        raise RuntimeError(f"The lab did not finish a query (HTTP {status})")
    hits = answer.get("hits") or {}
    return "", len(hits.get("events") or hits.get("sequences") or [])


def _load(cid: str, events: dict[str, dict[str, Any]]) -> None:
    lines = []
    for name, event in events.items():
        lines += [json.dumps({"create": {"_index": INDEX, "_id": name}}), json.dumps(event)]
    reply = _request(cid, "_bulk?refresh=true", "\n".join(lines) + "\n")
    if reply.get("errors") is not False or len(reply.get("items", [])) != len(events):
        raise RuntimeError("The lab could not load its events")


def _index(cid: str) -> dict[str, str]:
    types = {name: field_type(name) for name in elastic_fields()}
    mapping = {name: {"type": kind} for name, kind in types.items()}
    _create_index(cid, INDEX, mapping | {SCENARIO: {"type": "keyword"}})
    return types


def run_queries(
    queries: dict[str, str], *, inventory: FieldInventory | None = None
) -> dict[str, str]:
    """Run each query. A lab that breaks is an error, never a result."""
    if inventory is not None:
        if not inventory.queryable_fields():
            raise ValueError("Field inventory has no queryable fields")
        properties, event = _inventory_mapping_and_event(inventory)
        with _node() as cid:
            _create_index(cid, INDEX, properties | {SCENARIO: {"type": "keyword"}})
            _load(cid, {"neutral": event})
            return {name: _search(cid, query)[0] for name, query in queries.items()}
    with _node() as cid:
        types = _index(cid)
        _load(cid, {"neutral": {name: _NEUTRAL[kind] for name, kind in types.items()}})
        return {name: _search(cid, query)[0] for name, query in queries.items()}


def verdict(hits: dict[str, int], names: dict[str, str]) -> list[str]:
    """What a hunt got wrong: it missed the activity, or it matched something that is not it."""
    wrong = [] if hits["match"] else ["missed the activity"]
    return wrong + [f"also matches {key}: {names[key]}" for key in names if hits[key]]


def run_scenarios(cases: dict[str, tuple[str, dict[str, Any]]]) -> dict[str, list[str]]:
    """Run each hunt over its own test events, one scenario at a time."""
    start = datetime(2026, 1, 1, tzinfo=UTC)
    with _node() as cid:
        _index(cid)
        results = {}
        for number, (case, (query, scenario)) in enumerate(cases.items()):
            other = scenario["lookalike"]
            groups = {"match": scenario["match"], "lookalike": other["events"]}
            names = {}
            for n, near in enumerate(scenario["near_misses"], 1):
                groups[f"near miss {n}"] = near["events"]
                names[f"near miss {n}"] = near["what"]
            names["lookalike"] = other["what"]
            hits = {}
            for group, events in groups.items():
                tag = f"{number}/{group}"
                rows = {
                    f"{tag}/{n}": event["fields"]
                    | {
                        "@timestamp": (
                            start + timedelta(seconds=event["after_seconds"])
                        ).isoformat(),
                        SCENARIO: tag,
                    }
                    for n, event in enumerate(events)
                }
                _load(cid, rows)
                error, hits[group] = _search(cid, query, tag)
                if error:
                    raise ValueError(f"Elasticsearch refused a query: {error}")
            results[case] = verdict(hits, names)
        return results
