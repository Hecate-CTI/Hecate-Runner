"""Per-run state persistence — tracks the daily draft and research quotas."""

from __future__ import annotations

import contextlib
import grp
import json
import logging
import os
from collections.abc import Iterator
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path

from hecate_agent.core.atomic_write import atomic_write_text

from hecate_runner.work_locks import exclusive_file_lock, lock_path_for

log = logging.getLogger(__name__)


def seconds_until_next_utc_day(*, now: datetime | None = None) -> float:
    """Seconds until the next UTC midnight (daily quota reset)."""
    current = now.astimezone(UTC) if now is not None else datetime.now(UTC)
    nxt = current.replace(hour=0, minute=0, second=0, microsecond=0) + timedelta(days=1)
    return max(1.0, (nxt - current).total_seconds())


def diagnose_state_file_access(path: Path) -> str | None:
    """Explain why operator quota stats may be blank under service isolation."""
    if not path.exists():
        return None
    try:
        path.read_text(encoding="utf-8")
        return None
    except PermissionError:
        hint = (
            f"Cannot read `{path}` (permission denied). "
            "Isolated services write this as group `hecate-data`."
        )
        try:
            gid = grp.getgrnam("hecate-data").gr_gid
        except KeyError:
            return hint + " Ensure your user can read the file."
        if gid not in os.getgroups():
            return (
                hint + " Your session is missing group `hecate-data` — run "
                "`newgrp hecate-data` or open a new terminal, then retry."
            )
        return hint + " Check ACLs/ownership on the workspace state file."
    except OSError as exc:
        return f"Cannot read `{path}`: {exc}"


@dataclass
class OrchestratorState:
    """Small on-disk struct so daily quota survives across systemd runs."""

    date: str = ""
    drafts_today: int = 0
    sweeps_today: int = 0
    research_runs_today: int = 0
    research_attempts_today: int = 0
    total_drafts_ever: int = 0
    total_sweeps_ever: int = 0
    last_run_iso: str = ""
    last_draft_iso: str = ""
    last_sweep_iso: str = ""
    consecutive_failures: int = 0
    extras: dict[str, str] = field(default_factory=dict)

    @classmethod
    def load(cls, path: Path) -> OrchestratorState:
        if not path.exists():
            return cls()
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
            return cls(**{k: v for k, v in data.items() if k in cls.__annotations__})
        except PermissionError:
            raise
        except (json.JSONDecodeError, TypeError) as exc:
            log.warning("state file %s corrupt (%s); resetting", path, exc)
            return cls()

    @classmethod
    def load_or_explain(cls, path: Path) -> tuple[OrchestratorState, str | None]:
        """Load quota state, or return empty state plus an operator-facing reason."""
        issue = diagnose_state_file_access(path)
        if issue:
            return cls(), issue
        try:
            return cls.load(path), None
        except PermissionError:
            return cls(), diagnose_state_file_access(path) or (
                f"Cannot read `{path}` (permission denied)."
            )

    def save(self, path: Path) -> None:
        with exclusive_file_lock(lock_path_for(path), blocking=True):
            atomic_write_text(path, json.dumps(asdict(self), indent=2))

    def sync_from(self, other: OrchestratorState) -> None:
        """Copy persisted fields from another instance in place."""
        for attr in self.__dataclass_fields__:
            val = getattr(other, attr)
            setattr(self, attr, dict(val) if isinstance(val, dict) else val)

    @classmethod
    @contextlib.contextmanager
    def mutate(cls, path: Path) -> Iterator[OrchestratorState]:
        """Atomically load, yield for modification, and persist quota state under flock."""
        with exclusive_file_lock(lock_path_for(path), blocking=True):
            state = cls.load(path)
            try:
                yield state
            finally:
                atomic_write_text(path, json.dumps(asdict(state), indent=2))

    # --- Behaviors ---------------------------------------------------------

    @staticmethod
    def _check_timestamp_spacing(last_iso: str, min_hours: float) -> tuple[bool, float]:
        if min_hours <= 0.0 or not last_iso:
            return True, 0.0
        try:
            last_dt = datetime.fromisoformat(last_iso)
            if last_dt.tzinfo is None:
                last_dt = last_dt.replace(tzinfo=UTC)
            elapsed = (datetime.now(UTC) - last_dt).total_seconds() / 3600.0
            if elapsed < min_hours:
                return False, elapsed
        except (ValueError, TypeError):
            pass
        return True, 0.0

    def check_spacing(self, min_hours: float) -> tuple[bool, float]:
        """Return (True, 0.0) if spacing between drafts is satisfied, or (False, elapsed_hours)."""
        return self._check_timestamp_spacing(self.last_draft_iso, min_hours)

    def check_sweep_spacing(self, min_hours: float) -> tuple[bool, float]:
        """Return (True, 0.0) if spacing between indicator sweeps is satisfied."""
        return self._check_timestamp_spacing(self.last_sweep_iso, min_hours)

    def check_and_reserve_draft(self, max_per_day: int) -> bool:
        """Return True if we're under quota (and consume one), False if capped."""
        self._roll_day()
        if self.drafts_today >= max_per_day:
            return False

        self.drafts_today += 1
        self.total_drafts_ever += 1
        return True

    def refund_draft(self) -> None:
        """Refund a reserved draft slot when a cycle fails or produces no draft."""
        self.drafts_today = max(0, self.drafts_today - 1)
        self.total_drafts_ever = max(0, self.total_drafts_ever - 1)

    def check_and_reserve_sweep(self, max_per_day: int) -> bool:
        """Return True if indicator sweeps are under daily cap (and consume one)."""
        self._roll_day()
        if self.sweeps_today >= max_per_day:
            return False

        self.sweeps_today += 1
        self.total_sweeps_ever += 1
        return True

    def refund_sweep(self) -> None:
        """Refund a reserved indicator sweep slot when a cycle fails or produces no draft."""
        self.sweeps_today = max(0, self.sweeps_today - 1)
        self.total_sweeps_ever = max(0, self.total_sweeps_ever - 1)

    def check_and_reserve_research(self, max_per_day: int, max_attempts: int | None = None) -> bool:
        """Return True if a web-searching research run is under quota (and consume one).

        Kept separate from the draft quota on purpose: a draft reservation is
        refunded when a cycle fails after research, but the search credits that
        research spent are not, so the retry would otherwise search again
        without limit. Parked non-threat items refund their research slot via
        refund_research(), up to max_attempts per day.
        """
        self._roll_day()
        if self.research_runs_today >= max_per_day:
            return False
        if max_attempts is not None and self.research_attempts_today >= max_attempts:
            return False
        self.research_runs_today += 1
        self.research_attempts_today += 1
        return True

    def refund_research(self) -> None:
        """Refund a reserved research run slot when research confirms the item is non-huntable and parked."""
        self.research_runs_today = max(0, self.research_runs_today - 1)

    def _roll_day(self) -> None:
        today = datetime.now(UTC).strftime("%Y-%m-%d")
        if self.date != today:
            self.date = today
            self.drafts_today = 0
            self.sweeps_today = 0
            self.research_runs_today = 0
            self.research_attempts_today = 0

    def mark_run(self, *, success: bool) -> None:
        self.last_run_iso = datetime.now(UTC).isoformat()
        if success:
            self.consecutive_failures = 0
        else:
            self.consecutive_failures += 1
