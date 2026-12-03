"""Composite CTI provider that fans out across multiple configured sources.

Wraps N ``CTIProvider`` instances (e.g. rss + otx + misp) behind the same
single-provider interface the orchestrator already knows, so
``Orchestrator`` never has to know it's talking to more than one source.

Which provider gets first pick each cycle is round-robined and persisted to
disk: a consistently high-volume source (e.g. RSS across ten feeds) would
otherwise crowd out a slower one (e.g. MISP with few new events) purely by
always being checked first. A source is only skipped in a given cycle if it
genuinely has nothing new — the rotation just decides tie-break order, not
which sources are eligible.

A single sub-provider raising is isolated (logged, skipped) rather than
sinking the whole cycle, mirroring how ``RssProvider`` already isolates a
single broken feed from the others.
"""

from __future__ import annotations

import json
import logging
import time
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

from hecate_agent.core.atomic_write import atomic_write_text

from hecate_runner.cti.base import CTIItem, CTIProvider
from hecate_runner.work_locks import exclusive_file_lock, lock_path_for

log = logging.getLogger(__name__)

#: Default cool-down after a sub-provider reports nothing new.
DEFAULT_EMPTY_TTL_SEC = 300.0


class MultiProviderError(RuntimeError):
    """Raised when the multi CTI provider is misconfigured."""


@dataclass
class MultiCursorState:
    """Persisted index of which sub-provider gets first pick next cycle."""

    next_index: int = 0

    @classmethod
    def load(cls, path: Path) -> MultiCursorState:
        if not path.exists():
            return cls()
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
            return cls(next_index=int(data.get("next_index", 0)))
        except (json.JSONDecodeError, TypeError, ValueError) as exc:
            log.warning("Multi CTI cursor file %s corrupt (%s); resetting", path, exc)
            return cls()

    def save(self, path: Path) -> None:
        with exclusive_file_lock(lock_path_for(path), blocking=True):
            atomic_write_text(path, json.dumps({"next_index": self.next_index}))


#: KEV / verified vuln intel only. ``github_poc`` is intentionally excluded:
#: a public exploit repo is not evidence of exploitation in the wild and must
#: not outrank primary CTI when priority tiers are enabled (falls through to
#: the lowest tier).
TIER_1_CRITICAL: frozenset[str] = frozenset({"cisa_kev", "vulncheck", "nuclei"})
TIER_2_THREAT_FEEDS: frozenset[str] = frozenset(
    {
        "lolbas",
        "loldrivers",
        "gtfobins",
        "cisa_advisories",
        "cisa_ics",
        "attack_deltas",
        "otx",
        "misp",
        "malwarebazaar",
        "abuse_ch",
        "msrc",
        "cloud_threat",
        "dfir_report",
        "anyrun",
        "vxunderground",
    }
)


class MultiProvider(CTIProvider):
    """Fans out ``next_item``/``acknowledge`` across multiple sub-providers."""

    name = "multi"

    def __init__(
        self,
        providers: list[CTIProvider],
        cursor_file: Path,
        priority_tiers: bool = False,
        *,
        empty_ttl_sec: float = DEFAULT_EMPTY_TTL_SEC,
        cooldown_file: Path | None = None,
    ):
        if not providers:
            raise MultiProviderError(
                "At least one sub-provider is required to use the multi CTI provider"
            )
        names = [p.name for p in providers]
        if len(set(names)) != len(names):
            raise MultiProviderError(
                f"Duplicate provider names passed to multi CTI provider: {names}"
            )
        self.providers = providers
        self.cursor_file = cursor_file
        self.cooldown_file = cooldown_file or (
            cursor_file.parent / f"{cursor_file.name}.cooldowns.json"
        )
        self.priority_tiers = priority_tiers
        self.empty_ttl_sec = max(0.0, float(empty_ttl_sec))
        self._by_name = {p.name: p for p in providers}
        #: Deadline until which a provider may be skipped after empty.
        self._empty_until: dict[str, float] = self._load_cooldowns()
        #: Deadline until which a provider is skipped after hitting a per-category quota.
        self._deferred_file = cursor_file.parent / f"{cursor_file.name}.deferred.json"
        self._deferred_until: dict[str, float] = self._load_deadline_map(self._deferred_file)

    # --- CTIProvider interface -----------------------------------------------

    def close(self) -> None:
        for provider in self.providers:
            provider.close()

    @staticmethod
    def _load_deadline_map(path: Path) -> dict[str, float]:
        if not path.exists():
            return {}
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                now = time.time()
                return {
                    str(k): float(v)
                    for k, v in data.items()
                    if isinstance(v, (int, float)) and float(v) > now
                }
        except Exception as exc:
            log.warning("Multi CTI deadline file %s unreadable (%s); starting fresh", path, exc)
        return {}

    def _load_cooldowns(self) -> dict[str, float]:
        return self._load_deadline_map(self.cooldown_file)

    def _prune_deadline_map(
        self, deadlines: dict[str, float], *, now: float | None = None
    ) -> dict[str, float]:
        """Drop expired entries so on-disk deadline files stay small."""
        cutoff = time.time() if now is None else now
        return {name: until for name, until in deadlines.items() if until > cutoff}

    def _mutate_deadline_map(
        self,
        path: Path,
        target_cache: dict[str, float],
        fn: Callable[[dict[str, float]], bool | None],
        *,
        label: str,
    ) -> None:
        """Load, update, prune, and save a cooldown/deferred map under flock."""
        try:
            with exclusive_file_lock(lock_path_for(path), blocking=True):
                merged = self._load_deadline_map(path)
                # Preserve any unpersisted in-memory entries (e.g. if earlier save failed).
                for k, v in target_cache.items():
                    if k not in merged and v > time.time():
                        merged[k] = v
                changed = fn(merged)
                pruned = self._prune_deadline_map(merged)
                target_cache.clear()
                target_cache.update(pruned)
                if changed is False and not path.exists():
                    return
                path.parent.mkdir(parents=True, exist_ok=True)
                atomic_write_text(path, json.dumps(pruned, indent=2))
        except Exception as exc:
            log.warning("Failed to save Multi CTI %s file %s: %s", label, path, exc)

    def _save_deferred(self) -> None:
        self._mutate_deadline_map(
            self._deferred_file, self._deferred_until, lambda _m: True, label="deferred"
        )

    def _is_deferred(self, name: str, *, now: float) -> bool:
        until = self._deferred_until.get(name)
        if until is None:
            return False
        if now >= until:
            self._deferred_until.pop(name, None)
            return False
        return True

    def _save_cooldowns(self) -> None:
        self._mutate_deadline_map(
            self.cooldown_file, self._empty_until, lambda _m: True, label="cooldown"
        )

    def _is_cooling_down(self, name: str, *, now: float) -> bool:
        until = self._empty_until.get(name)
        return until is not None and now < until

    def _mark_empty(self, name: str, *, now: float) -> None:
        if self.empty_ttl_sec <= 0:
            if name in self._empty_until:
                self._mutate_deadline_map(
                    self.cooldown_file,
                    self._empty_until,
                    lambda m: m.pop(name, None) is not None,
                    label="cooldown",
                )
            return
        deadline = now + self.empty_ttl_sec

        def _set_empty_deadline(m: dict[str, float]) -> bool:
            m[name] = max(m.get(name, 0.0), deadline)
            return True

        self._mutate_deadline_map(
            self.cooldown_file,
            self._empty_until,
            _set_empty_deadline,
            label="cooldown",
        )

    def _clear_empty(self, name: str) -> None:
        if name in self._empty_until:
            self._mutate_deadline_map(
                self.cooldown_file,
                self._empty_until,
                lambda m: m.pop(name, None) is not None,
                label="cooldown",
            )

    def next_item(self) -> CTIItem | None:
        cursor = MultiCursorState.load(self.cursor_file)
        now = time.time()

        if self.priority_tiers:
            # Priority tiers: KEV/vuln intel first, then threat feeds; PoC repos last
            tier1 = [p for p in self.providers if p.name in TIER_1_CRITICAL]
            tier2 = [p for p in self.providers if p.name in TIER_2_THREAT_FEEDS]
            tier3 = [
                p
                for p in self.providers
                if p.name not in TIER_1_CRITICAL and p.name not in TIER_2_THREAT_FEEDS
            ]
            tiers = [t for t in (tier1, tier2, tier3) if t]
        else:
            tiers = [self.providers]

        for tier in tiers:
            t_count = len(tier)
            t_start = cursor.next_index % t_count
            # If every active (non-deferred) provider in the tier is cooling down,
            # probe only one (rotation start) so a stalled source like OTX cannot
            # serialize N * request_timeout on the intake cycle. Quota-deferred
            # providers stay skipped until their deferral expires so lower tiers run.
            active_in_tier = [p for p in tier if not self._is_deferred(p.name, now=now)]
            force_probe = bool(active_in_tier) and all(
                self._is_cooling_down(p.name, now=now) for p in active_in_tier
            )
            forced_probes = 0
            for offset in range(t_count):
                idx = (t_start + offset) % t_count
                provider = tier[idx]
                if self._is_deferred(provider.name, now=now):
                    log.debug(
                        "Multi CTI: skipping %s (quota deferred)",
                        provider.name,
                    )
                    continue
                if not force_probe and self._is_cooling_down(provider.name, now=now):
                    log.debug(
                        "Multi CTI: skipping %s (empty within TTL)",
                        provider.name,
                    )
                    continue
                if force_probe and forced_probes >= 1:
                    break
                try:
                    item = provider.next_item()
                except Exception as exc:  # one bad source shouldn't sink the cycle
                    log.warning(
                        "CTI sub-provider %r failed (%s); cooling down and trying the next configured source",
                        provider.name,
                        exc,
                    )
                    self._mark_empty(provider.name, now=now)
                    if force_probe:
                        forced_probes += 1
                        self._advance_rotation_past(provider.name)
                    continue
                if item is not None:
                    self._clear_empty(provider.name)
                    log.info(
                        "Multi CTI: picked %s (rotation advances once the item is acknowledged)",
                        provider.name,
                    )
                    return item
                self._mark_empty(provider.name, now=now)
                if force_probe:
                    forced_probes += 1
                    self._advance_rotation_past(provider.name)

        log.debug("No new entries across %d configured CTI sources", len(self.providers))
        return None

    def acknowledge(self, item: CTIItem) -> None:
        provider = self._by_name.get(item.source)
        if provider is None:
            log.warning(
                "Cannot acknowledge CTI item: unknown source %r (known: %s)",
                item.source,
                list(self._by_name),
            )
            return
        sub_cursor = getattr(provider, "cursor_file", None)
        if isinstance(sub_cursor, Path):
            with exclusive_file_lock(lock_path_for(sub_cursor), blocking=True):
                provider.acknowledge(item)
        else:
            provider.acknowledge(item)
        if provider.name in self._deferred_until or self._deferred_file.exists():
            self._mutate_deadline_map(
                self._deferred_file,
                self._deferred_until,
                lambda m: m.pop(provider.name, None) is not None,
                label="deferred",
            )
        self._advance_rotation_past(provider.name)

    def defer(self, item: CTIItem, cooldown_sec: float = 300.0) -> None:
        """Temporarily skip *item*'s source without consuming the item.

        Used when a provider's item hits a per-category quota (for example, the
        daily indicator-sweep cap) while other behavioral feeds still have quota
        available. The item stays queued for later cycles while rotation and
        priority tiers advance past this source temporarily.
        """
        provider = self._by_name.get(item.source)
        if provider is None:
            return
        ttl = max(self.empty_ttl_sec, float(cooldown_sec))
        if ttl > 0:
            deadline = time.time() + ttl

            def _set_defer_deadline(m: dict[str, float]) -> bool:
                m[provider.name] = max(m.get(provider.name, 0.0), deadline)
                return True

            self._mutate_deadline_map(
                self._deferred_file,
                self._deferred_until,
                _set_defer_deadline,
                label="deferred",
            )
        self._advance_rotation_past(provider.name)

    def _advance_rotation_past(self, name: str) -> None:
        """Point the rotation at the source after `name`.

        Called only after the sub-provider acknowledged successfully: if that
        raises, the item stays queued and the rotation must stay put so the
        retry comes back to the same source.
        """
        try:
            idx = [p.name for p in self.providers].index(name)
        except ValueError:  # pragma: no cover - guarded by the caller
            return
        with exclusive_file_lock(lock_path_for(self.cursor_file), blocking=True):
            cursor = MultiCursorState.load(self.cursor_file)
            cursor.next_index = (idx + 1) % len(self.providers)
            cursor.save(self.cursor_file)
        log.debug(
            "Multi CTI: rotation now starts at %s",
            self.providers[cursor.next_index].name,
        )
