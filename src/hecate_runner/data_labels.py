"""Public or private: the labels a person puts on Runner's inputs and hunts.

Core's ``data_rules`` decides what a label allows. This module only stores the
labels. Input without one is private, and every function that sets public
needs the name of the person doing it.

Queue labels are bound to the text by its hash, so replacing a labelled file
does not carry the label over.
"""

from __future__ import annotations

import hashlib
import json
import re
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import yaml
from hecate_agent.core import data_rules
from hecate_agent.core.atomic_write import atomic_write_text

_QUEUE_FILE = ".data-labels.json"
_HUNT_FILE = Path(".hecate") / "hunt-labels.json"
_HUNT_ID = re.compile(r"H-\d{4,}")
_FRONTMATTER = re.compile(r"\A---\n(.*?)\n---\n", re.S)


def _read(path: Path) -> dict[str, Any]:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def _record(path: Path, key: str, name: str) -> None:
    if data_rules.person_label(name) != data_rules.PUBLIC:
        raise ValueError("Name the person who labels this public")
    path.parent.mkdir(parents=True, exist_ok=True)
    entry = {"by": name.strip(), "at": datetime.now(UTC).isoformat(timespec="seconds")}
    atomic_write_text(path, json.dumps({**_read(path), key: entry}, indent=2) + "\n")


def _key(text: str) -> str:
    return hashlib.sha256(text.strip().encode("utf-8")).hexdigest()


def label_text_public(queue_dir: Path, text: str, name: str) -> None:
    """Record that ``name`` labelled exactly this queue file's text public."""
    _record(queue_dir / _QUEUE_FILE, _key(text), name)


def text_label(queue_dir: Path, text: str) -> str:
    known = _key(text) in _read(queue_dir / _QUEUE_FILE)
    return data_rules.PUBLIC if known else data_rules.PRIVATE


def label_hunt_public(workspace: Path, hunt_id: str, name: str) -> None:
    """Record that ``name`` labelled a finished hunt public. The hunt file is not changed."""
    if not _HUNT_ID.fullmatch(hunt_id):
        raise ValueError("Hunt IDs must look like H-0001")
    _record(workspace / _HUNT_FILE, hunt_id, name)


def hunt_label(workspace: Path, hunt_id: str, text: str) -> str:
    """A hunt's label: what a person recorded, else its own ``data_label``, else private."""
    if hunt_id in _read(workspace / _HUNT_FILE):
        return data_rules.PUBLIC
    match = _FRONTMATTER.match(text)
    try:
        frontmatter = yaml.safe_load(match.group(1)) if match else None
    except yaml.YAMLError:
        frontmatter = None
    value = frontmatter.get("data_label") if isinstance(frontmatter, dict) else None
    return data_rules.clean_label(value)


def require_public_hunt(workspace: Path, hunt_id: str, files: dict[str, str], service: str) -> None:
    """Refuse to send a hunt to an outside service unless it is public."""
    text = next((body for path, body in files.items() if path.endswith(f"/{hunt_id}.md")), "")
    label = hunt_label(workspace, hunt_id, text)
    if label != data_rules.PUBLIC:
        raise data_rules.DataRuleError(
            f"{hunt_id} is {label}, so it was not sent to {service}. "
            f"To allow it: hecate-runner label {hunt_id} --public-by NAME"
        )


def require_stored_hunt_public(workspace: Path, hunt_id: str, service: str) -> None:
    """``require_public_hunt`` for a hunt that is already queued, using the file as it is now."""
    files = {
        path.as_posix(): path.read_text(encoding="utf-8")
        for path in (workspace / "hunts").glob(f"**/{hunt_id}.md")
    }
    require_public_hunt(workspace, hunt_id, files, service)


def stricter_hunt(workspace: Path, hunt_id: str, text: str, added: str) -> str:
    """``text`` with the label it needs after material labelled ``added`` joined the hunt."""
    label = data_rules.strictest(hunt_label(workspace, hunt_id, text), added)
    match = _FRONTMATTER.match(text)
    if label == data_rules.PUBLIC or match is None:
        return text
    known = _read(workspace / _HUNT_FILE)
    if known.pop(hunt_id, None) is not None:
        atomic_write_text(workspace / _HUNT_FILE, json.dumps(known, indent=2) + "\n")
    lines = [line for line in match.group(1).split("\n") if not line.startswith("data_label:")]
    return "---\n" + "\n".join([*lines, f"data_label: {label}"]) + "\n---\n" + text[match.end() :]


def describe(summary: dict[str, Any]) -> str:
    """One line for the hunt pack: its label and where its text was generated."""
    made = {
        "local": "on the local model only",
        "cloud": "by a cloud model",
        "local and cloud": "partly by a cloud model, partly on the local model",
        "no model": "without a model",
        "unknown": "in part by a step that did not report its model",
    }[summary["generated"]]
    models = ", ".join(f"{name} ({place})" for name, place in summary["models"].items())
    return f"{summary['label']}; generated {made}" + (f": {models}" if models else "")
