"""Save hunts written straight from a public report, one hunt file per query, for a person to review."""

from __future__ import annotations

import hashlib
import html
import json
import re
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from hecate_agent.core.field_inventory import FieldInventory
from hecate_agent.core.hunt_ids import hunt_id_lock, next_hunt_id
from hecate_agent.core.report_hunts import record
from hecate_agent.core.sigma_transpiler import SigmaTranspiler

from hecate_runner.data_labels import describe
from hecate_runner.generated_queries import RECORD, SCHEMA
from hecate_runner.hunt_writer import draft_hunt_path
from hecate_runner.lifecycle import find_hunt_path, parse_hunt_frontmatter
from hecate_runner.pack_lab import IMAGE
from hecate_runner.workspace_paths import query_directory, read_artifact, write_artifact

QUERY_FILE = "hunt.eql"
EVENTS_FILE = "test-events.json"
# A document on purpose: deploys and searches pick up .yml, .spl and the like, and nobody has run these.
SIGMA_FILE = "sigma.md"
LINES_SHOWN = 10  # some hunts look for ninety names
INVENTORY_KEYS = ("inventory_status", "inventory_draft", "inventory_source_sha256")


def inventory_metadata(inventory: FieldInventory) -> dict[str, Any]:
    """Inventory provenance fields recorded with a hunt draft and its query record."""
    return {
        "inventory_status": inventory.status,
        "inventory_draft": inventory.draft,
        "inventory_source_sha256": inventory.source_sha256,
    }


def has_inventory(saved: dict[str, Any]) -> bool:
    """True when a saved report-hunt record carries field-inventory provenance."""
    entry = (saved.get("queries") or {}).get(QUERY_FILE)
    return any(key in saved for key in INVENTORY_KEYS) or (
        isinstance(entry, dict) and any(key in entry for key in INVENTORY_KEYS)
    )


def inventory_mismatch(saved: dict[str, Any], inventory: FieldInventory) -> str:
    """Why ``inventory`` does not match the inventory recorded with a hunt, or empty."""
    entry = (saved.get("queries") or {}).get(QUERY_FILE)
    source = saved if any(key in saved for key in INVENTORY_KEYS) else entry
    if not isinstance(source, dict) or not any(key in source for key in INVENTORY_KEYS):
        return ""
    if source.get("inventory_status") != inventory.status:
        return (
            f"inventory status {inventory.status!r} does not match saved "
            f"{source.get('inventory_status')!r}"
        )
    if bool(source.get("inventory_draft")) != inventory.draft:
        return "inventory draft flag does not match the saved inventory"
    if source.get("inventory_source_sha256") != inventory.source_sha256:
        return "inventory digest does not match the saved inventory"
    return ""


def format_cost(cost_usd: float | None) -> str:
    """Format model cost so sub-cent Haiku runs do not display as $0.00."""
    amount = float(cost_usd or 0.0)
    return f"${amount:.4f}" if 0 < amount < 0.01 else f"${amount:.2f}"


def _line(value: Any) -> str:
    """Text that came from a report or a model, as one harmless line."""
    text = html.escape(" ".join(str(value).split()), quote=False)
    return re.sub(r"([\\`*_\[\]|])", r"\\\1", text)


def _fenced(text: str) -> str:
    fence = "`" * max(3, 1 + max((len(run) for run in re.findall(r"`+", text)), default=0))
    return f"{fence}\n{text}\n{fence}"


def checks_line(entry: dict[str, Any]) -> str:
    """What has been checked, in the one line of a draft that a lab run replaces."""
    lab = entry.get("lab")
    run = entry.get("lab_run") or {}
    if lab == "passed" and run.get("events") == "tested":
        checked = "finds its test events in the lab"
        if run["also_matches"]:
            checked += f", but **also matches {_line('; '.join(run['also_matches']))}**"
    elif lab == "passed":
        checked = "Elasticsearch runs it in the lab, where no event was meant to match"
        if run.get("events"):
            checked += f" ({_line(run['events'])})"
    elif lab:
        checked = f"**failed its lab run: {_line(run['error'])}**"
    elif entry["parses"]:
        checked = "parses"
    else:
        checked = "**not checked by a parser; it needs a lab run before approval**"
    if entry.get("inventory_status"):
        field_scope = f"fields from {entry['inventory_status']} inventory" + (
            " (draft)" if entry.get("inventory_draft") else ""
        )
    else:
        field_scope = "known Elastic fields only"
    line = f"Checks: {checked}; {field_scope}; quote found in the report."
    if "sigma" in entry:
        none = entry["sigma"]
        line += (
            f" {_line(none[0].upper() + none[1:])}." if none else f" Sigma version: `{SIGMA_FILE}`."
        )
    return line


def sigma_text(sigma: dict[str, Any]) -> str:
    """The Sigma rule and its queries for other targets, for a person to copy."""
    parts = [
        "# Sigma version",
        "A model translated the Elastic hunt. In the lab, this rule's Elastic form gave the same "
        "results as the hunt on the same made-up events.",
        _fenced(sigma["rule"].strip()),
        "## Other targets",
        "Converted from the rule. **Not run on any of these platforms.**",
    ]
    for target, state in sigma["conversions"].items():
        name = SigmaTranspiler.TARGET_METADATA[target]["name"]
        if target == "elastic_eql":
            continue
        parts.append(f"### {_line(name)}")
        query = sigma["queries"].get(target)
        parts.append(_fenced(query) if query else f"Not converted: {_line(state['error'])}")
    return "\n\n".join(parts) + "\n"


def _quoted(lines: list[str]) -> str:
    return "\n".join(f"> {_line(line)}" for line in lines if line.strip())


def _basis(hunt_id: str, hunt: dict[str, Any]) -> list[str]:
    """The report's own words first, then what is not from the report."""
    found = [_quoted(hunt["quote"].splitlines())]
    if lines := hunt.get("value_lines"):
        found += ["Where the report gives the values in the query:", _quoted(lines[:LINES_SHOWN])]
        if (more := len(lines) - LINES_SHOWN) > 0:
            found.append(f"{more} more in `queries/{hunt_id}/{RECORD}`.")
    if added := hunt.get("added"):
        found.append(f"Hecate's own reasoning, not in the report: {_line(added)}")
    if lacking := hunt.get("not_in_report"):
        found.append(f"Not in the report: {_line(', '.join(lacking))}")
    return found


def _hunt_text(
    hunt_id: str, hunt: dict[str, Any], found: dict[str, Any], job: dict[str, Any], summary: str
) -> str:
    title = " ".join(hunt["title"].split()) or "Untitled hunt"
    fields = {
        "hunt_id": hunt_id,
        "title": f"DRAFT - {title}",
        "status": "planning",
        "data_label": job["label"],
        "generated_with": job["generated"],
        "generation_models": list(job["models"]),
        "source_claims_reviewed": False,
        "readiness": "unvalidated",
        "date": f"{datetime.now(UTC):%Y-%m-%d}",
        "hunter": "hecate-runner report-hunts (draft)",
        "platform": [],
        "tactics": [],
        "techniques": [],
        "data_sources": [],
        "related_hunts": [],
        "findings_count": 0,
        "true_positives": 0,
        "false_positives": 0,
        "customer_deliverables": [],
        "tags": ["draft", "auto-generated", "requires-human-review"],
    }
    if "rewrites" in found:
        fields["rewrites"] = found["rewrites"]
    # JSON is valid YAML and keeps a title from adding fields of its own.
    header = "\n".join(
        f"{key}: {json.dumps(value, ensure_ascii=False)}" for key, value in fields.items()
    )
    inventory_line = ""
    if found.get("inventory_status"):
        inv_draft = " (draft)" if found.get("inventory_draft") else ""
        inv_digest = found.get("inventory_source_sha256") or "none"
        inventory_line = (
            f"\n- Field inventory: {found['inventory_status']}{inv_draft} (digest: {inv_digest})"
        )
    lines = [
        f"---\n{header}\n---",
        f"# {hunt_id}: DRAFT - {_line(title)}",
        "Written from a report by a model. Nothing has checked that it finds the activity, or that you have the data it needs.",
        "## Query",
        _fenced(hunt["query"]),
        checks_line(
            hunt | {k: found[k] for k in ("inventory_status", "inventory_draft") if k in found}
        ),
        "## What it rests on",
        *_basis(hunt_id, hunt),
        "## Source",
        f"- Data: {describe(job)}\n- Report digest: {found['report_sha256']}{inventory_line}",
    ]
    if summary:
        lines.append(f"Gaps and rejected hunts from the same report: `research/{summary}`")
    if "note" in found:
        lines.append(f"Rewritten from {found['rewrites']} after this note: {_line(found['note'])}")
    return "\n\n".join(lines) + "\n"


def _summary_text(ids: list[str], found: dict[str, Any], job: dict[str, Any]) -> str:
    def listing(entries: list[str]) -> str:
        return "\n".join(f"- {entry}" for entry in entries) or "None."

    def gap(entry: Any) -> str:
        if not isinstance(entry, dict):
            return _line(entry)
        reason = _line(entry.get("reason") or "no reason given")
        return f"{_line(entry.get('behaviour') or 'unnamed')}: {reason}"

    rejected = [
        f"{_line(hunt['title'])}: {_line('; '.join(hunt['problems']))}\n\n{_fenced(hunt['query'])}\n"
        for hunt in found["rejected"]
    ]
    kept = [
        f"{hunt_id}: {_line(hunt['title'])}"
        + ("" if hunt["parses"] else " (not checked by a parser)")
        for hunt_id, hunt in zip(ids, found["hunts"], strict=True)
    ]
    inv_meta = ""
    if found.get("inventory_status"):
        inv_draft = " (draft)" if found.get("inventory_draft") else ""
        inv_digest = found.get("inventory_source_sha256") or "none"
        inv_meta = (
            f"\n- Field inventory: {found['inventory_status']}{inv_draft} (digest: {inv_digest})"
        )
    skipped = found.get("nothing_to_hunt")
    return "\n\n".join(
        [
            "# Hunts from one report",
            f"- Data: {describe(job)}\n- Report digest: {found['report_sha256']}{inv_meta}\n- Cost: {format_cost(job.get('cost_usd'))}",
            "## Hunts to review",
            listing(kept),
            "## Not covered",
            listing([gap(entry) for entry in found["not_covered"]]),
            "## Rejected",
            listing(rejected),
            *(["## Parts with nothing to hunt", listing(list(map(_line, skipped)))] if skipped else []),
            "## Context, not hunted",
            listing([_line(entry) for entry in found["context"]]),
        ]
    ) + "\n"  # fmt: skip


def read_summary(text: str) -> tuple[list[str], list[str]]:
    """The hunt IDs and the gaps in a summary. Every entry there is one line, so no entry can end a section."""

    def entries(name: str) -> list[str]:
        section = re.search(rf"^## {name}\n\n(.*?)(?=\n\n## |\Z)", text, re.M | re.S)
        if section is None:
            raise ValueError(f"it has no section {name!r}")
        lines = [line[2:] for line in section[1].splitlines() if line.startswith("- ")]
        return [html.unescape(re.sub(r"\\([\\`*_\[\]|])", r"\1", line)) for line in lines]

    return [entry.split(":", 1)[0] for entry in entries("Hunts to review")], entries("Not covered")


def _saved(workspace: Path, hunt_id: str) -> tuple[dict[str, Any], str]:
    """A hunt's record and its query, if the query is still the one that was checked."""
    folder = query_directory(workspace, hunt_id)
    saved = json.loads(read_artifact(folder / RECORD, workspace))
    query = read_artifact(folder / QUERY_FILE, workspace)
    if saved["queries"][QUERY_FILE]["sha256"] != hashlib.sha256(query.encode()).hexdigest():
        raise ValueError("its query changed after it was checked")
    return dict(saved), query


def saved_hunt(workspace: Path, hunt_id: str) -> tuple[dict[str, Any], dict[str, Any]]:
    """A hunt awaiting review: its record, and its title, quote and query."""
    query = awaiting_lab(workspace, hunt_id)
    saved, _ = _saved(workspace, hunt_id)
    entry = saved["queries"][QUERY_FILE]
    return saved, as_shown(entry, query)


def as_shown(entry: dict[str, Any], query: str) -> dict[str, Any]:
    """A saved hunt as a model is shown it. An older record has one quote."""
    return {
        "title": entry["title"],
        "quote": entry["quote"],
        "quotes": entry.get("quotes") or [entry["quote"]],
        "added": entry.get("added") or "",
        "query": query.strip(),
    }


def awaiting_lab(workspace: Path, hunt_id: str) -> str:
    """The exact query to run. Raises ValueError with a reason if this hunt is not up for review."""
    try:
        path = find_hunt_path(workspace, hunt_id)
        status = parse_hunt_frontmatter(read_artifact(path, workspace))[0]["status"] if path else ""
        _, query = _saved(workspace, hunt_id)
    except (OSError, KeyError, TypeError, json.JSONDecodeError) as exc:
        raise ValueError("it was not written from a report") from exc
    if status != "planning":
        raise ValueError(f"it is {status or 'missing'}, not awaiting review")
    return query


def save_lab_result(
    workspace: Path,
    hunt_id: str,
    query: str,
    error: str,
    *,
    events: str = "",
    also_matches: tuple[str, ...] = (),
    scenario: dict[str, Any] | None = None,
    inventory: FieldInventory | None = None,
    sigma: dict[str, Any] | None = None,
) -> None:
    """Record a lab run of exactly this query, in its record and in the draft.

    ``events`` is "tested", or why no test events were run. The events are kept beside the query,
    and so is a Sigma version, unless ``sigma`` has a ``problem``.
    """
    root = workspace / "hunts"
    with hunt_id_lock(root):
        if awaiting_lab(workspace, hunt_id) != query:
            raise ValueError("its query changed during the lab run")
        saved, _ = _saved(workspace, hunt_id)
        entry = saved["queries"][QUERY_FILE]
        old_line = checks_line(entry)
        entry["lab"] = "failed" if error else "passed"
        lab_run: dict[str, Any] = {
            "image": IMAGE,
            "date": f"{datetime.now(UTC):%Y-%m-%d}",
            "error": error,
            "events": events,
            "also_matches": list(also_matches),
        }
        if inventory is not None:
            lab_run["inventory_status"] = inventory.status
            lab_run["inventory_source_sha256"] = inventory.source_sha256
        entry["lab_run"] = lab_run
        if sigma is not None:
            entry["sigma"] = f"No Sigma version: {sigma['problem']}" if sigma["problem"] else ""
        path = find_hunt_path(workspace, hunt_id)
        assert path is not None
        text = read_artifact(path, workspace).replace(old_line, checks_line(entry), 1)
        write_artifact(
            query_directory(workspace, hunt_id) / RECORD,
            json.dumps(saved, indent=2, ensure_ascii=False) + "\n",
            workspace,
        )
        if scenario:
            write_artifact(
                query_directory(workspace, hunt_id) / EVENTS_FILE,
                json.dumps(scenario, indent=2, ensure_ascii=False) + "\n",
                workspace,
            )
        sigma_path = query_directory(workspace, hunt_id) / SIGMA_FILE
        if sigma is not None and sigma["problem"]:
            sigma_path.unlink(missing_ok=True)
        elif sigma is not None:
            write_artifact(sigma_path, sigma_text(sigma), workspace)
        write_artifact(path, text, workspace)


def earlier_runs(workspace: Path, report_sha256: str) -> list[Path]:
    return sorted((workspace / "research").glob(f"report-{report_sha256[:12]}*.md"))


def save_hunts(
    workspace: Path,
    found: dict[str, Any],
    job: dict[str, Any],
    *,
    summarize: bool = True,
    inventory: FieldInventory | None = None,
) -> tuple[list[str], str]:
    """Save every kept hunt. Returns the hunt IDs and the name of the report's summary."""
    now = datetime.now(UTC)
    earlier = len(earlier_runs(workspace, found["report_sha256"]))
    suffix = f"-{earlier + 1}" if earlier else ""
    summary = f"report-{found['report_sha256'][:12]}{suffix}.md" if summarize else ""
    root = workspace / "hunts"
    ids = []
    for hunt in found["hunts"]:
        query = hunt["query"] + "\n"
        kept = {
            key: found[key]
            for key in (
                "report_sha256",
                "prompt_sha256",
                "model",
                "rewrites",
                "note",
                "inventory_status",
                "inventory_draft",
                "inventory_source_sha256",
            )
            if key in found
        }
        entry = {
            "schema": SCHEMA,
            **kept,
            "queries": {QUERY_FILE: record(hunt, query, inventory=inventory)},
        }
        with hunt_id_lock(root):
            hunt_id = next_hunt_id(root)
            folder = workspace / "queries" / hunt_id
            folder.mkdir(parents=True)
            path = draft_hunt_path(root, hunt_id, now)
            path.parent.mkdir(parents=True, exist_ok=True)
            # The record goes first: a query without one is blocked, never the other way round.
            write_artifact(
                folder / RECORD, json.dumps(entry, indent=2, ensure_ascii=False) + "\n", workspace
            )
            write_artifact(folder / QUERY_FILE, query, workspace)
            write_artifact(path, _hunt_text(hunt_id, hunt, found, job, summary), workspace)
        ids.append(hunt_id)
    if summary:
        (workspace / "research").mkdir(exist_ok=True)
        write_artifact(workspace / "research" / summary, _summary_text(ids, found, job), workspace)
    return ids, summary
