"""Offline replay of distinct Windows RDP accounts per source. No query generation."""

from __future__ import annotations

import re
from collections import Counter, deque
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from ipaddress import IPv4Address, IPv4Network
from typing import Any

import yaml

from hecate_runner.replay_holdout import event_group

PROFILE = "windows_rdp_distinct_accounts"
_PRIVATE = tuple(IPv4Network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"))
_CONDITION = re.compile(
    r"selection\s*\|\s*count\(TargetUserName\)\s+by\s+IpAddress\s*>\s*([1-9][0-9]{0,3})"
)
_FIELDS = {"EventID", "LogonType", "IpAddress", "TargetUserName", "@timestamp"}
Event = dict[str, Any]


class _RuleLoader(yaml.SafeLoader):
    """Avoid accepting ambiguous duplicate selection or log source keys."""

    def construct_mapping(self, node: yaml.MappingNode, deep: bool = False) -> dict[Any, Any]:
        result = super().construct_mapping(node, deep)
        if len(result) != len(node.value):
            raise ValueError("Duplicate rule key")
        return result


@dataclass(frozen=True)
class RdpRule:
    networks: tuple[IPv4Network, ...]
    threshold: int
    interval: timedelta | None

    @classmethod
    def parse(cls, raw: str, profile: Any) -> RdpRule:
        """Only this explicitly selected legacy count dialect has distinct semantics."""
        if not isinstance(profile, dict) or profile.get("type") != PROFILE:
            raise ValueError("Unsupported aggregation profile")
        interval = None
        if profile != {"type": PROFILE, "window": "batch"}:
            seconds = profile.get("window_seconds")
            if (
                set(profile) != {"type", "window_seconds"}
                or type(seconds) is not int
                or not 1 <= seconds <= timedelta.max.days * 86400
            ):
                raise ValueError("Specify batch or a positive rolling interval in whole seconds")
            interval = timedelta(seconds=seconds)
        try:
            doc = yaml.load(raw, Loader=_RuleLoader)
            source = doc["logsource"]
            detection = doc["detection"]
            selection = detection["selection"]
            match = _CONDITION.fullmatch(detection["condition"].strip())
            ranges = selection["IpAddress|cidr"]
            if (
                source
                not in (
                    {"category": "authentication"},
                    {"category": "authentication", "product": "windows"},
                )
                or "correlation" in doc
                or "timeframe" in doc
                or set(detection) != {"selection", "condition"}
                or set(selection) - {"EventID", "LogonType", "IpAddress|cidr"}
                or str(selection["LogonType"]) != "10"
                or str(selection.get("EventID", 4624)) != "4624"
                or not match
                or not isinstance(ranges, list)
                or not 1 <= len(ranges) <= 64
                or not all(isinstance(r, str) and "/" in r for r in ranges)
            ):
                raise ValueError
            networks = tuple(IPv4Network(n) for n in ranges)
            if any(not any(n.subnet_of(p) for p in _PRIVATE) for n in networks):
                raise ValueError
            return cls(networks, int(match[1]), interval)
        except (KeyError, TypeError, ValueError, AttributeError, yaml.YAMLError):
            raise ValueError("Unsupported RDP rule or log source") from None

    def matches(self, events: list[Event]) -> bool:
        """Intervals are half-open. A prebounded batch is one independent window."""
        by_source: dict[IPv4Address, list[tuple[datetime, str]]] = {}
        for event in events:
            when = _timestamp(event) if self.interval else datetime.min
            if str(event.get("EventID")) != "4624" or str(event.get("LogonType")) != "10":
                continue
            account = event.get("TargetUserName")
            address = event.get("IpAddress")
            if not isinstance(address, str) or not isinstance(account, str):
                continue
            account = account.strip().casefold()
            if account in {"", "-"}:
                continue
            try:
                source = IPv4Address(address)
            except ValueError:
                continue
            if any(source in net for net in self.networks):
                by_source.setdefault(source, []).append((when, account))
        for logins in by_source.values():
            active: deque[tuple[datetime, str]] = deque()
            counts: Counter[str] = Counter()
            for when, account in sorted(logins):
                while self.interval and active and when - active[0][0] >= self.interval:
                    _, expired = active.popleft()
                    counts[expired] -= 1
                    if not counts[expired]:
                        del counts[expired]
                active.append((when, account))
                counts[account] += 1
                if len(counts) > self.threshold:
                    return True
        return False


def _timestamp(event: Event) -> datetime:
    try:
        raw = event["@timestamp"]
        if not isinstance(raw, str) or "T" not in raw:
            raise ValueError
        dt = datetime.fromisoformat(raw)
        if dt.tzinfo is None:
            raise ValueError
        return dt.astimezone(UTC)
    except (KeyError, ValueError, OverflowError):
        raise ValueError(
            "Rolling replay requires a timestamp with timezone on every event"
        ) from None


def batch(value: Any) -> list[Event]:
    """Reject nested values and extra fields. Missing login data cannot contribute."""
    if not isinstance(value, list) or not 1 <= len(value) <= 1000:
        raise ValueError("Expected 1-1000 authentication records per batch")
    for e in value:
        if (
            not isinstance(e, dict)
            or set(e) - _FIELDS
            or any(type(v) not in (str, int) for v in e.values())
        ):
            raise ValueError("Invalid authentication record")
    if not any(
        isinstance(e.get("TargetUserName"), str)
        and e["TargetUserName"].strip() not in {"", "-"}
        and isinstance(e.get("IpAddress"), str)
        and e["IpAddress"].strip()
        and "EventID" in e
        and "LogonType" in e
        for e in value
    ):
        raise ValueError("Missing login evidence")
    return value


def login_group(event: Event) -> str:
    """Ignore timestamps, account case and differences between numbers and strings."""
    return event_group(
        {key: str(v).strip().casefold() for key, v in event.items() if key != "@timestamp"}
    )


def score_windows(raw: str, case: dict[str, Any]) -> dict[str, Any]:
    rule = RdpRule.parse(raw, case["aggregation"])
    outcomes: dict[str, list[bool]] = {}
    total = 0
    seen = set()
    for label in ("positive", "benign"):
        windows = case.get(label)
        if not isinstance(windows, list) or not 1 <= len(windows) <= 1000:
            raise ValueError("Expected positive and benign observation windows")
        outcomes[label] = []
        for value in windows:
            events = batch(value)
            total += len(events)
            if total > 10000:
                raise ValueError("Too many authentication records")
            # Reusing individual events across visible boundary tests is fine.
            # Identical batches, including permutations, are never two tests.
            key = tuple(
                sorted(
                    (login_group(e), _timestamp(e) if rule.interval else datetime.min)
                    for e in events
                )
            )
            if key in seen:
                raise ValueError("Duplicate observation window")
            seen.add(key)
            outcomes[label].append(rule.matches(events))
    tp, fp = sum(outcomes["positive"]), sum(outcomes["benign"])
    fn, tn = len(outcomes["positive"]) - tp, len(outcomes["benign"]) - fp
    return dict(
        status="failed" if fp or fn else "passed",
        sample_count=total,
        evaluation_unit="window",
        window_count=tp + fp + tn + fn,
        positive_count=tp + fn,
        benign_count=fp + tn,
        aggregation=case["aggregation"],
        tp=tp,
        fp=fp,
        fn=fn,
        tn=tn,
        errors=[],
    )
