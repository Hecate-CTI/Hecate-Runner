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
from dataclasses import dataclass
from pathlib import Path

from hecate_agent.core.atomic_write import atomic_write_text

from hecate_runner.cti.base import CTIItem, CTIProvider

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

    # --- CTIProvider interface -----------------------------------------------

    def close(self) -> None:
        for provider in self.providers:
            provider.close()

    def _load_cooldowns(self) -> dict[str, float]:
        if not self.cooldown_file.exists():
            return {}
        try:
            data = json.loads(self.cooldown_file.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                now = time.time()
                return {
                    str(k): float(v)
                    for k, v in data.items()
                    if isinstance(v, (int, float)) and float(v) > now
                }
            return {}
        except Exception as exc:
            log.warning(
                "Multi CTI cooldown file %s unreadable (%s); starting fresh",
                self.cooldown_file,
                exc,
            )
            return {}

    def _save_cooldowns(self) -> None:
        try:
            self.cooldown_file.parent.mkdir(parents=True, exist_ok=True)
            atomic_write_text(self.cooldown_file, json.dumps(self._empty_until, indent=2))
        except Exception as exc:
            log.warning("Failed to save Multi CTI cooldown file %s: %s", self.cooldown_file, exc)

    def _is_cooling_down(self, name: str, *, now: float) -> bool:
        until = self._empty_until.get(name)
        return until is not None and now < until

    def _mark_empty(self, name: str, *, now: float) -> None:
        if self.empty_ttl_sec <= 0:
            if name in self._empty_until:
                self._empty_until.pop(name, None)
                self._save_cooldowns()
            return
        self._empty_until[name] = now + self.empty_ttl_sec
        self._save_cooldowns()

    def _clear_empty(self, name: str) -> None:
        if name in self._empty_until:
            self._empty_until.pop(name, None)
            self._save_cooldowns()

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
            # If every provider in the tier is cooling down, probe only one
            # (rotation start) so a stalled source like OTX cannot serialize
            # N * request_timeout on the intake cycle. Advance rotation when that
            # forced probe is empty/failed so the next cycle tries another source.
            force_probe = all(
                self._is_cooling_down(tier[(t_start + o) % t_count].name, now=now)
                for o in range(t_count)
            )
            forced_probes = 0
            for offset in range(t_count):
                idx = (t_start + offset) % t_count
                provider = tier[idx]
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
        provider.acknowledge(item)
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
        cursor = MultiCursorState.load(self.cursor_file)
        cursor.next_index = (idx + 1) % len(self.providers)
        cursor.save(self.cursor_file)
        log.debug(
            "Multi CTI: rotation now starts at %s",
            self.providers[cursor.next_index].name,
        )
