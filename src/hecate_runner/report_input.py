"""Common local report reader for behavior extraction and pack generation."""

from __future__ import annotations

import hashlib
import json
import os
import stat
from pathlib import Path


def read_report(path: Path, *, reports: bool = True) -> tuple[str, str]:
    limit = 1048576 if reports else 65536
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        raise ValueError(
            "Expected regular UTF-8 briefs up to 64 KiB or reports up to 1 MiB"
        ) from exc
    with os.fdopen(fd, "rb") as stream:
        if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
            raise ValueError("Expected regular UTF-8 briefs up to 64 KiB or reports up to 1 MiB")
        raw = stream.read(limit + 1)
    if len(raw) > limit:
        raise ValueError("Expected regular UTF-8 briefs up to 64 KiB or reports up to 1 MiB")
    text = raw.decode("utf-8")
    if path.suffix == ".json":
        item = json.loads(text)
        if not isinstance(item, dict) or not isinstance(item.get("content"), str):
            raise ValueError(f"{path.name}: expected a Hecate feed item with text content")
        text = item["content"]
    return "sha256:" + hashlib.sha256(raw).hexdigest(), text
