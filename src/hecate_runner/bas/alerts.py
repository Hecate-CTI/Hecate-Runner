"""Authoritative Splunk fired-alert evidence, correlated to one BAS run."""

from __future__ import annotations

import json
import math
from collections.abc import Iterator
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any
from urllib.parse import quote


@dataclass(frozen=True)
class AlertProof:
    name: str
    sid: str
    triggered_at: str
    latency_sec: float
    event: dict[str, Any]


def _search_text(query: str) -> str:
    query = query.strip()
    return query[7:].strip() if query.startswith("search ") else query


def _parse_timestamp(value: Any) -> float | None:
    """Parse an epoch int/float or ISO-8601 string into a finite UTC epoch float."""
    if value is None or value == "" or isinstance(value, bool):
        return None
    try:
        if isinstance(value, (int, float)):
            t_val = float(value)
        else:
            try:
                t_val = float(value)
            except (TypeError, ValueError):
                t_val = datetime.fromisoformat(str(value).replace("Z", "+00:00")).timestamp()
        return t_val if math.isfinite(t_val) else None
    except (TypeError, ValueError, OverflowError):
        return None


def _extract_observed_epoch(row: dict[str, Any], candidates: tuple[str, ...]) -> float | None:
    for candidate in candidates:
        val = _nested_get(row, candidate) if "." in candidate else row.get(candidate)
        parsed = _parse_timestamp(val)
        if parsed is not None:
            return parsed
    return None


def find_fired_alert(
    client: Any,
    *,
    name: str,
    query: str,
    owner: str,
    app: str,
    run_id: str,
    hunt_id: str,
    started: datetime,
    ended: datetime,
    excluded_sid: str,
) -> AlertProof | None:
    """Require a server alert record and matching evidence in its own job.

    Search results, index names and client-provided alert-like event fields are
    never alert evidence. Failures propagate so callers can report unavailable
    verification rather than an alert miss.
    """
    namespace = f"/servicesNS/{quote(owner, safe='')}/{quote(app, safe='')}"
    escaped = quote(name, safe="")
    definition = client._request(
        "GET", f"{namespace}/saved/searches/{escaped}", params={"output_mode": "json"}
    )
    definitions = definition.get("entry", [])
    if len(definitions) != 1 or definitions[0].get("name") != name:
        return None
    remote_query = definitions[0].get("content", {}).get("search", "")
    if not isinstance(remote_query, str) or _search_text(remote_query) != _search_text(query):
        return None
    response = client._request(
        "GET", f"{namespace}/alerts/fired_alerts/{escaped}", params={"output_mode": "json"}
    )
    now = datetime.now(UTC).timestamp()
    for entry in response.get("entry", []):
        content = entry.get("content", {})
        sid = content.get("sid")
        if (
            content.get("savedsearch_name") != name
            or not isinstance(sid, str)
            or not sid
            or sid == excluded_sid
        ):
            continue
        try:
            triggered = _parse_timestamp(content["trigger_time"])
        except KeyError:
            continue
        if triggered is None or not started.timestamp() - 10 <= triggered <= now + 30:
            continue
        # Bounded evidence read. Aggregations which drop the correlation marker
        # cannot establish that this firing belongs to this execution.
        for event in client.get_search_results(sid, count=100):
            row = dict(event)
            if isinstance(row.get("_raw"), str):
                try:
                    raw = json.loads(row["_raw"])
                    if isinstance(raw, dict):
                        row = {**raw, **row}
                except (TypeError, ValueError):
                    pass
            if row.get("hecate_bas_run_id") != run_id or row.get("hecate_hunt_id") != hunt_id:
                continue
            observed = _extract_observed_epoch(
                row, ("timestamp_utc", "UtcTime", "_time", "event_time")
            )
            if observed is None:
                continue
            if not started.timestamp() - 10 <= observed <= ended.timestamp() + 30:
                continue
            return AlertProof(
                name=name,
                sid=sid,
                triggered_at=datetime.fromtimestamp(triggered, UTC).isoformat(),
                latency_sec=max(0.0, triggered - started.timestamp()),
                event=row,
            )
    return None


def _nested_get(doc: dict[str, Any], *paths: str) -> Any:
    for path in paths:
        if path in doc:
            return doc[path]
        cur: Any = doc
        for part in path.split("."):
            if not isinstance(cur, dict):
                cur = None
                break
            cur = cur.get(part)
        if cur is not None:
            return cur
    return None


def find_elastic_fired_alert(
    client: Any,
    *,
    kibana_url: str,
    api_key: str,
    rule_id: str,
    query: str,
    run_id: str,
    hunt_id: str,
    started: datetime,
    ended: datetime,
) -> AlertProof | None:
    """Require an Elastic Detection Engine rule and correlated alert signal.

    Verifies the deployed rule in Kibana has not drifted from the local EQL
    query, then searches Detection Engine signals for a server-triggered alert
    within the execution window carrying this run's correlation markers.
    """
    base_url = kibana_url.strip().rstrip("/")
    headers = {
        "Authorization": f"ApiKey {api_key}",
        "kbn-xsrf": "true",
        "Content-Type": "application/json",
    }
    rule_resp = client.get(
        f"{base_url}/api/detection_engine/rules",
        params={"rule_id": rule_id},
        headers=headers,
    )
    if rule_resp.status_code == 404:
        return None
    rule_resp.raise_for_status()
    rule_doc = rule_resp.json()
    if not isinstance(rule_doc, dict) or rule_doc.get("rule_id") != rule_id:
        return None
    remote_query = rule_doc.get("query", "")
    if not isinstance(remote_query, str) or remote_query.strip() != query.strip():
        return None

    now = datetime.now(UTC).timestamp()
    rule_name = str(rule_doc.get("name") or rule_id)

    def iter_hits() -> Iterator[Any]:
        # Search a bounded execution window and page through busy rules. A
        # capped or failed search is not proof that no matching alert exists.
        for offset in range(0, 10000, 100):
            response = client.post(
                f"{base_url}/api/detection_engine/signals/search",
                headers=headers,
                json={
                    "query": {
                        "bool": {
                            "filter": [
                                {"term": {"kibana.alert.rule.rule_id": rule_id}},
                                {
                                    "range": {
                                        "@timestamp": {
                                            "gte": datetime.fromtimestamp(
                                                started.timestamp() - 10, UTC
                                            ).isoformat(),
                                            "lte": datetime.fromtimestamp(
                                                now + 30, UTC
                                            ).isoformat(),
                                        }
                                    }
                                },
                            ]
                        }
                    },
                    "from": offset,
                    "size": 100,
                    "sort": [{"@timestamp": {"order": "desc"}}],
                },
            )
            response.raise_for_status()
            payload = response.json()
            hits_object = payload.get("hits") if isinstance(payload, dict) else None
            hits = hits_object.get("hits") if isinstance(hits_object, dict) else None
            if not isinstance(hits, list):
                raise ValueError("Elastic alert search returned malformed hits")
            yield from hits
            if len(hits) < 100:
                return
        raise ValueError("Elastic alert search reached its 10000-result limit")

    for hit in iter_hits():
        if not isinstance(hit, dict):
            continue
        source = hit.get("_source")
        if not isinstance(source, dict):
            continue
        alert_rule_id = _nested_get(source, "kibana.alert.rule.rule_id", "signal.rule.id")
        if alert_rule_id != rule_id:
            continue
        alert_id = str(
            hit.get("_id") or _nested_get(source, "kibana.alert.uuid", "signal.id") or ""
        ).strip()
        if not alert_id:
            continue
        triggered = _extract_observed_epoch(
            source,
            ("kibana.alert.start", "signal.created_at", "@timestamp", "trigger_time"),
        )
        if triggered is None or not started.timestamp() - 10 <= triggered <= now + 30:
            continue

        row = dict(source)
        orig = _nested_get(source, "kibana.alert.original_event")
        if isinstance(orig, dict):
            row = {**orig, **row}
        if row.get("hecate_bas_run_id") != run_id or row.get("hecate_hunt_id") != hunt_id:
            continue
        observed = (
            _extract_observed_epoch(
                orig,
                ("timestamp_utc", "UtcTime", "_time", "event_time", "@timestamp", "event.created"),
            )
            if isinstance(orig, dict)
            else None
        )
        if observed is None:
            observed = _extract_observed_epoch(
                source,
                (
                    "timestamp_utc",
                    "UtcTime",
                    "_time",
                    "event_time",
                    "kibana.alert.original_time",
                    "event.created",
                ),
            )
        if observed is None or not started.timestamp() - 10 <= observed <= ended.timestamp() + 30:
            continue
        return AlertProof(
            name=rule_name,
            sid=alert_id,
            triggered_at=datetime.fromtimestamp(triggered, UTC).isoformat(),
            latency_sec=max(0.0, triggered - started.timestamp()),
            event=row,
        )
    return None
