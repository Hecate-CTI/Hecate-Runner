"""Run saved report hunts on one disposable Elastic node that has no network.

A pass means Elasticsearch accepted the exact saved query and ran it over an index holding
every field Hecate knows. It does not mean the hunt finds the activity: no event here is
meant to match.
"""

from __future__ import annotations

import json
from typing import Any

from hecate_agent.core.report_hunts import elastic_fields

from hecate_runner.pack_lab import _create_index, _docker, _node, _request

INDEX = "report-hunts"
_BOOLEAN = {"file.code_signature.signed", "container.security_context.privileged"}
_NEUTRAL: dict[str, Any] = {
    "ip": "10.0.0.1",
    "long": 0,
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


def _search(cid: str, query: str) -> str:
    """Why Elasticsearch refused the query, or an empty string if it ran to the end."""
    reply = _docker(
        "exec", "-i", cid,
        "curl", "-sS", "--noproxy", "*", "--max-time", "25", "-w", "\n%{http_code}",
        "-H", "Content-Type: application/json", "--data-binary", "@-",
        f"http://127.0.0.1:9200/{INDEX}/_eql/search",
        data=json.dumps({"query": query, "size": 10}),
    )  # fmt: skip
    body, _, status = reply.rpartition("\n")
    answer = json.loads(body)
    if status == "400":
        error = answer.get("error") or {}
        cause = (error.get("root_cause") or [error])[0]
        return " ".join(str(cause.get("reason") or "Elasticsearch refused the query").split())[:400]
    if (
        status != "200"
        or answer.get("is_partial") is not False
        or answer.get("is_running") is not False
        or answer.get("timed_out")
        or answer.get("shard_failures")
    ):
        raise RuntimeError(f"The lab did not finish a query (HTTP {status})")
    return ""


def run_queries(queries: dict[str, str]) -> dict[str, str]:
    """Run each query. A lab that breaks is an error, never a result."""
    types = {name: field_type(name) for name in elastic_fields()}
    event = {name: _NEUTRAL[kind] for name, kind in types.items()}
    with _node() as cid:
        _create_index(cid, INDEX, {name: {"type": kind} for name, kind in types.items()})
        lines = [json.dumps({"create": {"_index": INDEX, "_id": "neutral"}}), json.dumps(event)]
        if _request(cid, "_bulk?refresh=true", "\n".join(lines) + "\n").get("errors") is not False:
            raise RuntimeError("The lab could not load its event")
        return {name: _search(cid, query) for name, query in queries.items()}
