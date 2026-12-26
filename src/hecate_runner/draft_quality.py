"""Validate structured hunt metadata without changing source quotations."""

from __future__ import annotations

import json
import re
from typing import Any

import yaml
from hecate_agent.core import attack_matrix

_TECHNIQUE = re.compile(r"T[0-9]{4}(?:\.[0-9]{3})?")


def current_techniques(values: Any) -> list[str]:
    """Accept active IDs only. A replacement can represent a narrower behaviour."""
    if isinstance(values, str):
        values = [values]
    if not isinstance(values, (list, tuple, set)):
        return []
    ids = dict.fromkeys(t.strip().upper() for t in values if isinstance(t, str))
    active = []
    for tid in ids:
        if not _TECHNIQUE.fullmatch(tid):
            continue
        if attack_matrix.is_using_stix():
            if attack_matrix.get_technique(tid) is None:
                continue
        elif tid.split(".")[0] == "T1562" or attack_matrix.get_superseding_technique_id(tid):
            # The bundled fallback matrix predates these revocations.
            continue
        active.append(tid)
    return active


def frontmatter_techniques(text: str) -> set[str]:
    head, sep, _ = text[4:].partition("\n---\n")
    if not text.startswith("---\n") or not sep:
        return set()
    try:
        fields = yaml.safe_load(head)
    except yaml.YAMLError:
        return set()
    return set(current_techniques(fields.get("techniques"))) if isinstance(fields, dict) else set()


def enrich_header(text: str, techniques: list[str] | None, when: str) -> str:
    """Edit only the two top-level YAML values. Leave nested keys and prose intact."""
    if not text.startswith("---\n"):
        raise ValueError("Missing hunt frontmatter")
    head, sep, body = text[4:].partition("\n---\n")
    node = yaml.compose(head, Loader=yaml.SafeLoader)
    if not sep or not isinstance(node, yaml.MappingNode):
        raise ValueError("Invalid hunt frontmatter")
    updates = {"last_enriched_at": when}
    if techniques is not None:
        updates["techniques"] = json.dumps(techniques)
    edits = []
    seen = set()
    for key, value in node.value:
        if key.value in seen:
            raise ValueError("Duplicate hunt metadata field")
        seen.add(key.value)
        if key.value in updates:
            start = key.start_mark.index
            end = value.end_mark.index
            end = len(head[:end].rstrip())
            edits.append((start, end, f"{key.value}: {updates.pop(key.value)}"))
    for start, end, replacement in reversed(edits):
        head = head[:start] + replacement + head[end:]
    for key, content in updates.items():
        head = f"{key}: {content}\n" + head
    if techniques is not None and yaml.safe_load(head)["techniques"] != techniques:
        raise ValueError("Technique update failed validation")
    return "---\n" + head + sep + body


class InvalidDraftError(ValueError):
    """A generated draft needs human input before it can enter the catalog."""


def validate_markdown(hunt_id: str, markdown: str) -> None:
    """Use Core's file validator on a private, short-lived copy before committing."""
    from pathlib import Path
    from tempfile import TemporaryDirectory

    from hecate_agent.core.hunt_parser import validate_hunt_file_with_warnings

    from hecate_runner.workspace_paths import normalize_hunt_id

    with TemporaryDirectory(prefix="hecate-validate-") as directory:
        path = Path(directory) / f"{normalize_hunt_id(hunt_id)}.md"
        path.write_text(markdown, encoding="utf-8")
        valid, errors, _ = validate_hunt_file_with_warnings(path)
        if not valid:
            raise InvalidDraftError("Draft failed Core validation: " + "; ".join(errors))


def rule_problem(
    doc: dict[str, Any], filename: str, *, check_translation: bool = True
) -> str | None:
    """Reject unusable generated proposals before validation, probing or deployment."""
    from hecate_agent.api import transpile_sigma_rule
    from hecate_agent.core.sigma_evaluator import SigmaEvaluator
    from hecate_agent.core.sigma_review_policy import review_block_reason

    try:
        reason = review_block_reason(doc, filename=filename)
    except (ValueError, TypeError, KeyError, AttributeError):
        return "Malformed Sigma metadata"
    if reason:
        return reason
    source = doc.get("logsource")
    detection = doc.get("detection")
    if not isinstance(source, dict) or not (source.get("category") or source.get("service")):
        return "Missing Sigma log source"
    if not isinstance(detection, dict) or not detection.get("condition"):
        return "Missing Sigma detection condition"
    tags = doc.get("tags", [])
    if not isinstance(tags, list) or not all(isinstance(t, str) for t in tags):
        return "Invalid Sigma tags"
    tids = [t[7:].upper() for t in tags if re.match(r"^attack\.t[0-9]", t, re.I)]
    if set(tids) - set(current_techniques(tids)):
        return "Unknown or retired ATT&CK technique tag"
    raw = yaml.safe_dump(doc, sort_keys=False)
    try:
        if SigmaEvaluator(raw).errors:
            return "Unsupported Sigma predicate"
        if check_translation and not any(
            r.success and r.query and r.query.strip() for r in transpile_sigma_rule(raw).values()
        ):
            return "No supported native translation"
    except (ValueError, TypeError, KeyError, RuntimeError, AttributeError):
        return "Sigma compilation failed"
    return None
