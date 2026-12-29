"""Common local report reader for behavior extraction and pack generation."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path


def read_report(path: Path, *, reports: bool = True) -> tuple[str, str]:
    limit = 1048576 if reports else 65536
    if path.is_symlink() or not path.is_file() or path.stat().st_size > limit:
        raise ValueError("Expected regular UTF-8 briefs up to 64 KiB or reports up to 1 MiB")
    raw = path.read_bytes()
    text = raw.decode("utf-8")
    if path.suffix == ".json":
        item = json.loads(text)
        if not isinstance(item, dict) or not isinstance(item.get("content"), str):
            raise ValueError(f"{path.name}: expected a Hecate feed item with text content")
        text = item["content"]
    return "sha256:" + hashlib.sha256(raw).hexdigest(), text
