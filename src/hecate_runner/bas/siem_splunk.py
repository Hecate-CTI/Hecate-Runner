"""Splunk search jobs and fired alert verification."""

from __future__ import annotations

import time
from collections.abc import Callable
from datetime import datetime, timedelta
from typing import TYPE_CHECKING

from hecate_agent.core.splunk_credentials import splunk_token as splunk_role_token

from hecate_runner.bas import alerts
from hecate_runner.bas.alerts import AlertProof
from hecate_runner.bas.forwarder import resolve_splunk_verify_ssl, synthetic_splunk_index
from hecate_runner.bas.siem_adapters import (
    LAB_RESULT_LIMIT,
    LIVE_RESULT_LIMIT,
    BackendSearchResult,
    LiveEvidence,
    LiveRequest,
    PollBudget,
    PollingLimits,
    VerificationAdapter,
    note_uncorrelated,
    poll_lab,
    start_lab_budget,
)

if TYPE_CHECKING:
    from hecate_agent.core.splunk_client import SplunkClient


class SplunkVerificationAdapter(VerificationAdapter):
    credential_names = "SPLUNK_HOST and SPLUNK_TOKEN"
    lab_credentials_note = "SPLUNK_HOST / read credentials missing; skipped SIEM lab proof."
    lab_search_label = "Lab search"
    lab_error_label = "Lab SIEM proof error"
    suffix = ".spl"
    deploy_target = "splunk_spl"
    alert_label = "alert"
    miss_label = "Search job"
    no_alert_note = (
        "SIEM alert firing remains unverified; no correlated fired-alert record was observed."
    )
    forwarded_label = "sensor event(s) to Splunk"

    @property
    def host(self) -> str:
        return self.env.get("SPLUNK_HOST") or self.env.get("SPLUNK_URL") or ""

    @property
    def configured(self) -> bool:
        return bool(
            self.host and (splunk_role_token("read", self.env) or self.env.get("SPLUNK_PASSWORD"))
        )

    def synthetic_index(self) -> str:
        return synthetic_splunk_index(self.workspace)

    def procedure_query(self, command: str, executable: str) -> str:
        command = command.replace('"', '\\"')
        return f'CommandLine="*{command}*" OR Image="*{executable}*"'

    def _client(self) -> SplunkClient:
        from hecate_agent.core.splunk_client import SplunkClient

        return SplunkClient(
            host=self.host,
            token=splunk_role_token("read", self.env),
            username=self.env.get("SPLUNK_USERNAME"),
            password=self.env.get("SPLUNK_PASSWORD"),
            verify_ssl=resolve_splunk_verify_ssl(self.env, host_url=self.host),
        )

    def normalize_query(self, raw_query: str, *, index: str | None = None) -> str:
        """Normalize transpiled SPL query so it executes against raw JSON index events."""
        if index and index not in {"*", ""}:
            # Lab callers that pin an index go through the force-rewrite path.
            return self.lab_query(raw_query, index)
        clean = raw_query.strip()
        if clean.startswith("search "):
            clean = clean[7:].strip()

        # Normalize escaped backslashes for Splunk string literals
        clean = clean.replace("*\\\\", "*").replace("*\\", "*")

        if not clean.startswith("index=") and not clean.startswith("|"):
            return f"index=* | spath | search {clean}"
        return clean

    def lab_query(self, raw_query: str, index: str) -> str:
        """Ensure lab proof searches the synthetic index, even if SPL pins another.

        Idempotent for already-normalized lab queries, and preserves pipeline
        forms (``index=X | tstats ...``) instead of stuffing them under
        ``| spath | search``. Leading ``index=`` / ``INDEX=`` is matched
        case-insensitively. Inner refs (``where index=main``, etc.) are pinned
        to the lab index as well.
        """
        import re

        clean = raw_query.strip()
        if clean.lower().startswith("search "):
            clean = clean[7:].strip()
        clean = clean.replace("*\\\\", "*").replace("*\\", "*")
        idx = (index or "").strip() or synthetic_splunk_index(self.workspace)

        if clean.lower().startswith("index="):
            _, _, rest = clean.partition(" ")
            rest = rest.strip()
            if rest.startswith("|"):
                built = f"index={idx} {rest}"
            elif rest:
                built = f"index={idx} | spath | search {rest}"
            else:
                built = f"index={idx}"
        elif clean.startswith("|"):
            built = f"index={idx} {clean}"
        elif not clean:
            built = f"index={idx}"
        else:
            built = f"index={idx} | spath | search {clean}"

        # Pin remaining index= tokens (tstats where index=…, mid-query INDEX=…).
        return re.sub(
            r'(?i)\bindex\s*=\s*(?:"[^"]*"|\'[^\']*\'|[^\s|)]+)',
            f"index={idx}",
            built,
        )

    @staticmethod
    def _search(
        client: SplunkClient,
        query: str,
        earliest: str,
        budget: PollBudget,
        *,
        interval_sec: float,
        job_wait_sec: float,
        result_limit: int,
        empty_backoff_sec: float = 0.0,
        on_dispatch: Callable[[str], None] | None = None,
    ) -> BackendSearchResult:
        sid = client.create_search_job(query=query, earliest_time=earliest, latest_time="now")
        if on_dispatch is not None:
            on_dispatch(sid)
        job_budget = PollBudget(min(budget.deadline, time.perf_counter() + job_wait_sec))
        while job_budget.remaining():
            status = client.get_search_job_status(sid)
            content = status.get("entry", [{}])[0].get("content", {})
            if content.get("isDone"):
                events = client.get_search_results(sid, count=result_limit)
                if not events and empty_backoff_sec:
                    budget.pause(empty_backoff_sec)
                return BackendSearchResult(events=events, search_id=sid)
            job_budget.pause(interval_sec)
        return BackendSearchResult(search_id=sid)

    def verify_live(
        self,
        request: LiveRequest,
        limits: PollingLimits,
        notes: list[str],
    ) -> LiveEvidence:
        forwarded = self.forward_live(request, notes)
        try:
            client = self._client()
        except Exception as exc:
            notes.append(f"Splunk client initialization failed: {exc}")
            return LiveEvidence(request.query, error=True, client_init_failed=True)

        correlated = note_uncorrelated(forwarded, request, notes)
        evidence = LiveEvidence(self.normalize_query(request.query))
        earliest = (
            str(int((request.started - timedelta(seconds=60)).timestamp()))
            if request.started
            else "-2m"
        )

        def record_dispatch(sid: str) -> None:
            evidence.search = BackendSearchResult(search_id=sid)
            message = f"Dispatched Splunk search job ID: {sid}"
            if message not in notes:
                notes.append(message)

        def search(budget: PollBudget) -> BackendSearchResult:
            return self._search(
                client,
                evidence.query,
                earliest,
                budget,
                interval_sec=limits.interval_sec,
                job_wait_sec=10.0,
                result_limit=LIVE_RESULT_LIMIT,
                empty_backoff_sec=1.0,
                on_dispatch=record_dispatch,
            )

        def alert(name: str, sid: str, started: datetime, ended: datetime) -> AlertProof | None:
            return alerts.find_fired_alert(
                client,
                name=name,
                query=request.deployed_query,
                owner=self.env.get("SPLUNK_USER") or "nobody",
                app=self.env.get("SPLUNK_APP") or "search",
                run_id=request.run_id,
                hunt_id=request.hunt_id,
                started=started,
                ended=ended,
                excluded_sid=sid,
            )

        try:
            self.poll_live(
                request,
                limits,
                notes,
                evidence,
                search,
                alert if correlated else None,
                self._describe_match,
            )
            self.finish_live(request, limits, evidence, notes)
        except Exception as exc:
            evidence.error = True
            notes.append(f"Splunk search jobs API exception: {exc}")
        return evidence

    @staticmethod
    def _describe_match(result: BackendSearchResult, latency: float) -> str:
        return (
            f"Candidate search matched {len(result.events)} log event(s) in {latency:.3f}s; "
            "this is not proof of alert firing."
        )

    def verify_lab(
        self,
        query: str,
        index: str,
        limits: PollingLimits,
        settle_sec: float,
        notes: list[str],
    ) -> BackendSearchResult:
        client = self._client()
        budget = start_lab_budget(limits, settle_sec)

        def search(attempt_budget: PollBudget) -> BackendSearchResult:
            return self._search(
                client,
                query,
                "-5m",
                attempt_budget,
                interval_sec=limits.interval_sec,
                job_wait_sec=8.0,
                result_limit=LAB_RESULT_LIMIT,
            )

        result = poll_lab(budget, limits, search, notes)
        if result.search_id:
            notes.append(
                f"Search job {result.search_id} matched {len(result.events)} event(s) "
                f"after {limits.attempts} attempt(s)."
            )
        else:
            notes.append("No search job completed.")
        return result
