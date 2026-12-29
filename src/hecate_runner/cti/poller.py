"""Shared single-slot CTI queue polling loop for standalone pollers."""

from __future__ import annotations

import logging
from collections.abc import Callable
from pathlib import Path
from typing import Any

from hecate_runner.cti.file_queue import route_item_to_queue


def is_queue_occupied(queue_dir: Path, log: logging.Logger) -> bool:
    """Ensure ``queue_dir`` exists and report whether ``next.txt`` is non-empty."""
    queue_dir.mkdir(parents=True, exist_ok=True)
    next_file = queue_dir / "next.txt"
    if next_file.exists():
        try:
            if next_file.read_text(encoding="utf-8", errors="replace").strip():
                log.info("CTI queue slot occupied; nothing to do this poll.")
                return True
        except OSError:
            pass
    return False


def poll_one_to_queue(
    *,
    queue_dir: Path,
    provider: Any,
    error_type: type[Exception],
    empty_log: Callable[[], None],
    routed_log: Callable[[Any, Path], None],
    fail_label: str,
    log: logging.Logger,
) -> tuple[str | None, str | None]:
    """Fetch at most one item from ``provider`` and route it into ``queue_dir``.

    Returns ``(routed_identifier, error_message)``. Always closes ``provider``.
    """
    try:
        item = provider.next_item()
        if item is None:
            empty_log()
            return None, None
        routed_path = route_item_to_queue(queue_dir, item)
        provider.acknowledge(item)
        routed_log(item, routed_path)
        return item.identifier, None
    except error_type as exc:
        log.error("%s poll failed: %s", fail_label, exc)
        return None, str(exc)
    finally:
        provider.close()
