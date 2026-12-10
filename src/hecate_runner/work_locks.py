"""Process and thread locks for shared files and SIEM mutations on one workspace."""

from __future__ import annotations

import contextlib
import threading
from collections.abc import Iterator
from importlib import import_module
from pathlib import Path
from types import ModuleType
from typing import IO

_fcntl: ModuleType | None
try:
    _fcntl = import_module("fcntl")
except ImportError:
    _fcntl = None

_INPROC_GUARD = threading.Lock()
_INPROC_LOCKS: dict[Path, tuple[threading.RLock, int]] = {}
_THREAD_HELD = threading.local()


def _inproc_lock(path: Path) -> threading.RLock:
    """Get a lock and pin its registry entry until the caller releases it."""
    resolved = path.resolve(strict=False)
    with _INPROC_GUARD:
        entry = _INPROC_LOCKS.get(resolved)
        if entry is None:
            lock = threading.RLock()
            _INPROC_LOCKS[resolved] = (lock, 1)
        else:
            lock, users = entry
            _INPROC_LOCKS[resolved] = (lock, users + 1)
        return lock


def _release_inproc_lock(path: Path, lock: threading.RLock) -> None:
    # Callers pass the already resolved key used to acquire the registry entry.
    resolved = Path(path)
    with _INPROC_GUARD:
        entry = _INPROC_LOCKS.get(resolved)
        if entry is None or entry[0] is not lock:
            return
        users = entry[1] - 1
        if users <= 0:
            _INPROC_LOCKS.pop(resolved, None)
        else:
            _INPROC_LOCKS[resolved] = (lock, users)


def lock_path_for(target: Path) -> Path:
    """Return a sibling lockfile path whose inode stays constant across atomic replaces."""
    p = Path(target)
    return p.with_name(f".{p.name}.lock")


def siem_mutate_lock_path(workspace: Path) -> Path:
    """Shared lock for live SIEM deploy/reconcile/undeploy across processes."""
    return Path(workspace) / ".hecate" / "locks" / "siem-mutate.lock"


def acquire_work_lock(path: Path, *, blocking: bool = False) -> IO[str] | None:
    """Acquire an exclusive flock on ``path`` (nonblocking by default)."""
    path.parent.mkdir(parents=True, exist_ok=True)
    stream = path.open("a")
    if _fcntl is None:
        return stream
    flags = _fcntl.LOCK_EX if blocking else (_fcntl.LOCK_EX | _fcntl.LOCK_NB)
    try:
        _fcntl.flock(stream.fileno(), flags)
    except (BlockingIOError, OSError):
        stream.close()
        return None
    except BaseException:
        stream.close()
        raise
    return stream  # Closing all copies releases the lock, including after crashes.


@contextlib.contextmanager
def exclusive_file_lock(path: Path, *, blocking: bool = True) -> Iterator[None]:
    """Thread-reentrant, cross-thread and cross-process exclusive file lock."""
    resolved = Path(path).resolve(strict=False)
    held: dict[Path, tuple[IO[str], int]] | None = getattr(_THREAD_HELD, "locks", None)
    if held is None:
        held = {}
        _THREAD_HELD.locks = held

    mem_lock = _inproc_lock(resolved)
    try:
        with mem_lock:
            existing = held.get(resolved)
            if existing is not None:
                handle, depth = existing
                held[resolved] = (handle, depth + 1)
                try:
                    yield
                finally:
                    if depth + 1 <= 1:
                        held.pop(resolved, None)
                        handle.close()
                    else:
                        held[resolved] = (handle, depth)
                return

            acquired = acquire_work_lock(path, blocking=blocking)
            if acquired is None:
                raise TimeoutError(f"Could not acquire lock {path}")
            held[resolved] = (acquired, 1)
            try:
                yield
            finally:
                cur = held.get(resolved)
                if cur is not None:
                    cur_handle, cur_depth = cur
                    if cur_depth <= 1:
                        held.pop(resolved, None)
                        cur_handle.close()
                    else:
                        held[resolved] = (cur_handle, cur_depth - 1)
    finally:
        _release_inproc_lock(resolved, mem_lock)


@contextlib.contextmanager
def siem_mutate_lock(workspace: Path, *, dry_run: bool = False) -> Iterator[None]:
    """Serialize live SIEM mutations across maintenance, Slack HITL, CLI, and orchestrator."""
    if dry_run:
        yield
        return
    with exclusive_file_lock(siem_mutate_lock_path(workspace), blocking=True):
        yield


def record_seen_token_locked(
    path: Path,
    key: str,
    token: str,
    *,
    max_history: int = 500,
    lowercase: bool = True,
) -> list[str]:
    """Atomically read-modify-write a capped JSON list of seen CTI tokens under flock."""
    import json

    from hecate_agent.core.atomic_write import atomic_write_text

    clean = token.strip().lower() if lowercase else token.strip()
    if not clean:
        return []
    with exclusive_file_lock(lock_path_for(path), blocking=True):
        seen: list[str] = []
        if path.exists():
            try:
                raw = json.loads(path.read_text(encoding="utf-8"))
                items = raw.get(key, []) if isinstance(raw, dict) else []
                if isinstance(items, list):
                    seen = [
                        (str(x).strip().lower() if lowercase else str(x).strip())
                        for x in items
                        if x
                    ]
            except (OSError, ValueError, TypeError):
                seen = []
        if clean not in seen:
            seen.append(clean)
            if len(seen) > max_history:
                seen = seen[-max_history:]
            path.parent.mkdir(parents=True, exist_ok=True)
            atomic_write_text(path, json.dumps({key: seen}, indent=2))
        return seen
