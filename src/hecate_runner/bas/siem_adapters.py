"""Shared polling and evidence contracts for SIEM verification adapters."""

from __future__ import annotations

import time
from abc import ABC, abstractmethod
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any

from hecate_runner.bas.alerts import AlertProof

LIVE_RESULT_LIMIT = 25
LAB_RESULT_LIMIT = 10
LAB_MAX_ATTEMPTS = 5
LAB_DEFAULT_WAIT_SEC = 15.0
LAB_RETRY_SEC = 2.0

Event = dict[str, Any]
ForwardEvents = Callable[..., int]


@dataclass(frozen=True)
class PollingLimits:
    wait_sec: float
    interval_sec: float
    attempts: int | None = None


@dataclass(frozen=True)
class PollBudget:
    deadline: float

    def remaining(self) -> float:
        return max(0.0, self.deadline - time.perf_counter())

    def pause(self, delay: float) -> None:
        if remaining := self.remaining():
            time.sleep(min(delay, remaining))


@dataclass(frozen=True)
class BackendSearchResult:
    events: list[Event] = field(default_factory=list)
    search_id: str = ""


@dataclass(frozen=True)
class LiveRequest:
    hunt_id: str
    run_id: str
    query: str
    deployed_query: str
    expected_names: Sequence[str]
    started: datetime | None
    ended: datetime | None
    events: list[Event]
    forward_telemetry: bool
    detonation_clock: float


@dataclass
class LiveEvidence:
    query: str
    search: BackendSearchResult = field(default_factory=BackendSearchResult)
    query_latency_sec: float | None = None
    proof: AlertProof | None = None
    error: bool = False
    client_init_failed: bool = False


class VerificationAdapter(ABC):
    credential_names: str
    lab_credentials_note: str
    lab_search_label: str
    lab_error_label: str
    suffix: str
    deploy_target: str
    alert_label: str
    no_alert_note: str
    miss_label: str
    forwarded_label: str

    def __init__(self, workspace: Path, env: dict[str, str], forward: ForwardEvents) -> None:
        self.workspace = workspace
        self.env = env
        self.forward = forward

    @property
    @abstractmethod
    def configured(self) -> bool: ...

    @abstractmethod
    def synthetic_index(self) -> str: ...

    @abstractmethod
    def procedure_query(self, command: str, executable: str) -> str: ...

    @abstractmethod
    def lab_query(self, query: str, index: str) -> str: ...

    @abstractmethod
    def verify_live(
        self,
        request: LiveRequest,
        limits: PollingLimits,
        notes: list[str],
    ) -> LiveEvidence: ...

    @abstractmethod
    def verify_lab(
        self,
        query: str,
        index: str,
        limits: PollingLimits,
        settle_sec: float,
        notes: list[str],
    ) -> BackendSearchResult: ...

    def forward_live(self, request: LiveRequest, notes: list[str]) -> bool:
        if request.events and request.forward_telemetry:
            try:
                count = self.forward(request.events, workspace=self.workspace)
            except Exception as exc:
                notes.append(f"SIEM telemetry forwarding error: {exc}")
            else:
                notes.append(f"Forwarded {count} {self.forwarded_label}.")
                return count > 0
        return False

    def poll_live(
        self,
        request: LiveRequest,
        limits: PollingLimits,
        notes: list[str],
        evidence: LiveEvidence,
        search: Callable[[PollBudget], BackendSearchResult],
        alert_lookup: Callable[[str, str, datetime, datetime], AlertProof | None] | None,
        describe_match: Callable[[BackendSearchResult, float], str],
        *,
        require_first_attempt: bool = False,
    ) -> None:
        budget = PollBudget(time.perf_counter() + limits.wait_sec)
        started, ended = request.started, request.ended
        first_attempt = require_first_attempt
        while first_attempt or budget.remaining():
            first_attempt = False
            if not evidence.search.events:
                evidence.search = search(budget)
                if evidence.search.events:
                    latency = max(0.001, time.perf_counter() - request.detonation_clock)
                    evidence.query_latency_sec = latency
                    notes.append(describe_match(evidence.search, latency))

            if alert_lookup and started and ended:
                for name in request.expected_names:
                    try:
                        proof = alert_lookup(name, evidence.search.search_id, started, ended)
                    except Exception as exc:
                        message = f"Alert verification unavailable for {name}: {exc}"
                        if message not in notes:
                            notes.append(message)
                        continue
                    if proof:
                        evidence.proof = proof
                        notes.append(
                            f"Verified fired {self.alert_label} {proof.name} ({proof.sid}) "
                            "with this run's correlated event."
                        )
                        return

            if evidence.search.events and alert_lookup is None:
                return
            budget.pause(limits.interval_sec)

    def finish_live(
        self,
        request: LiveRequest,
        limits: PollingLimits,
        evidence: LiveEvidence,
        notes: list[str],
    ) -> None:
        if not evidence.proof and not evidence.search.events:
            if request.events:
                notes.append(
                    f"{self.miss_label} completed with 0 matches within {limits.wait_sec:.1f}s timeout."
                )
            else:
                notes.append("No telemetry arrived during detonation window.")
        if not evidence.proof:
            notes.append(self.no_alert_note)


def note_uncorrelated(forwarded: bool, request: LiveRequest, notes: list[str]) -> bool:
    if forwarded and request.expected_names:
        return True
    notes.append(
        "Alert firing cannot be correlated: a deployed hunt rule and forwarded run marker are required."
    )
    return False


def start_lab_budget(limits: PollingLimits, settle_sec: float) -> PollBudget:
    if settle_sec > 0:
        time.sleep(settle_sec)
    return PollBudget(time.perf_counter() + limits.wait_sec)


def poll_lab(
    budget: PollBudget,
    limits: PollingLimits,
    search: Callable[[PollBudget], BackendSearchResult],
    notes: list[str],
) -> BackendSearchResult:
    result = BackendSearchResult()
    attempts = limits.attempts or 1
    for attempt in range(1, attempts + 1):
        if not budget.remaining():
            break
        result = search(budget)
        if result.events:
            notes.append(f"Matched on attempt {attempt}/{attempts}.")
            break
        if attempt < attempts:
            budget.pause(LAB_RETRY_SEC)
    return result
