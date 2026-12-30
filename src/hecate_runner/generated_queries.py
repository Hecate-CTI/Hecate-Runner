"""Checks for native queries that were written directly, with no Sigma rule beside them.

The other gates read YAML rules, so they have nothing to say about such a query. Its own
record, ``queries/H-XXXX/generated.json``, holds the result of each check and the digest of
the query that was checked. Without a matching record that passed, the query is blocked.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

from hecate_runner.siem_targets import QUERY_TARGET_BY_SUFFIX
from hecate_runner.workspace_paths import query_directory, read_artifact

RECORD = "generated.json"
SCHEMA = "hecate-generated/1"


def _entries(workspace: Path, path: Path) -> dict[str, Any]:
    try:
        record = json.loads(read_artifact(path, workspace))
    except (OSError, ValueError):
        return {}
    if not isinstance(record, dict) or record.get("schema") != SCHEMA:
        return {}
    queries = record.get("queries")
    return queries if isinstance(queries, dict) else {}


def _problem(entry: Any, text: str) -> str:
    if not isinstance(entry, dict):
        return "has no Sigma rule and no record of its checks"
    if entry.get("sha256") != hashlib.sha256(text.encode()).hexdigest():
        return "changed after it was checked"
    unknown = entry.get("unknown_fields")
    if not isinstance(unknown, list):
        return "has no record of its fields being checked"
    if unknown:
        return f"uses unknown fields: {', '.join(map(str, unknown))}"
    if entry.get("quote_in_report") is not True:
        return "has no quote found in its report"
    lab = entry.get("lab")
    if lab not in (None, "passed"):
        return "did not pass its lab run"
    # Elasticsearch decides. The parser refuses some queries that it runs, and passes some it refuses.
    if entry.get("parses") is False and lab != "passed":
        return "does not parse"
    if entry.get("parses") is not True and lab != "passed":
        return "could not be checked by the parser and needs a lab run"
    return ""


def generated_query_blockers(workspace: Path, hunt_id: str) -> list[str]:
    """Why this hunt's directly written queries may not be approved or deployed (empty = ok)."""
    workspace = Path(workspace)
    try:
        directory = query_directory(workspace, hunt_id)
        files = sorted(directory.iterdir()) if directory.is_dir() else []
    except (OSError, ValueError) as exc:
        return [f"could not read the hunt's queries ({exc})"]
    entries = _entries(workspace, directory / RECORD)
    reasons = []
    for path in files:
        if path.suffix.lower() not in QUERY_TARGET_BY_SUFFIX:
            continue
        has_rule = any(path.with_suffix(suffix).is_file() for suffix in (".yml", ".yaml"))
        if has_rule and path.name not in entries:
            continue
        try:
            problem = _problem(entries.get(path.name), read_artifact(path, workspace))
        except (OSError, ValueError):
            problem = "could not be read"
        if problem:
            reasons.append(f"query {path.name} {problem}")
    return reasons
