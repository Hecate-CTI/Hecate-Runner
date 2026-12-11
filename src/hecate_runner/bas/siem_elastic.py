"""Elastic EQL search and Kibana alert verification."""

from __future__ import annotations

import contextlib
from datetime import UTC, datetime, timedelta
from urllib.parse import quote

import httpx

from hecate_runner.bas import alerts
from hecate_runner.bas.alerts import AlertProof
from hecate_runner.bas.forwarder import (
    elastic_ingest_index,
    resolve_elastic_verify_ssl,
    synthetic_elastic_index,
)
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


class ElasticVerificationAdapter(VerificationAdapter):
    credential_names = "ELASTIC_URL and ELASTIC_API_KEY"
    lab_credentials_note = "ELASTIC_URL / ELASTIC_API_KEY missing; skipped SIEM lab proof."
    lab_search_label = "Lab EQL search"
    lab_error_label = "Lab Elastic proof error"
    suffix = ".eql"
    deploy_target = "elastic_eql"
    alert_label = "Elastic alert"
    miss_label = "Elastic EQL search"
    no_alert_note = "SIEM alert firing remains unverified; no correlated Elastic Detection Engine alert was observed."
    forwarded_label = "ECS event(s) to Elastic"

    @property
    def url(self) -> str:
        return self.env.get("ELASTIC_URL", "").strip()

    @property
    def api_key(self) -> str:
        return self.env.get("ELASTIC_API_KEY", "").strip()

    @property
    def timestamp_field(self) -> str:
        return self.env.get("ELASTIC_TIMESTAMP_FIELD", "").strip() or "@timestamp"

    @property
    def configured(self) -> bool:
        return bool(self.url and self.api_key)

    def synthetic_index(self) -> str:
        return synthetic_elastic_index(self.workspace)

    def procedure_query(self, command: str, executable: str) -> str:
        command = command.replace('"', '\\"')
        executable = executable.replace('"', '\\"')
        return (
            f'process where process.command_line:"*{command}*" '
            f'or process.executable:"*{executable}"'
        )

    def lab_query(self, query: str, index: str) -> str:
        return query

    @staticmethod
    def search(
        client: httpx.Client,
        *,
        elastic_url: str,
        api_key: str,
        search_index: str,
        query: str,
        timestamp_field: str,
        start_dt: datetime,
        end_dt: datetime,
        limit: int = LIVE_RESULT_LIMIT,
        timeout_sec: int = 15,
    ) -> BackendSearchResult:
        base_url = elastic_url.strip().rstrip("/")
        clean_index = quote(search_index.strip(), safe=",*:-_.")
        endpoint = f"{base_url}/{clean_index}/_eql/search"
        clean_q = query.strip()
        # The request size bounds results. Appending a pipe changes semantics
        # and is invalid for EQL sample queries.
        eql_query = clean_q
        ts_field = (timestamp_field or "@timestamp").strip() or "@timestamp"
        body = {
            "query": eql_query,
            "size": limit,
            "timestamp_field": ts_field,
            "filter": {
                "range": {
                    ts_field: {
                        "gte": start_dt.isoformat(),
                        "lte": end_dt.isoformat(),
                    }
                }
            },
            "wait_for_completion_timeout": f"{max(1, timeout_sec - 2)}s",
            "keep_on_completion": False,
        }
        headers = {
            "Authorization": f"ApiKey {api_key}",
            "Content-Type": "application/json",
        }
        resp = client.post(
            endpoint,
            headers=headers,
            json=body,
        )
        resp.raise_for_status()
        data = resp.json()
        if not isinstance(data, dict) or data.get("error") is not None:
            raise ValueError("Elastic EQL search returned an error response")
        if data.get("is_running") or data.get("is_partial") or data.get("timed_out"):
            search_id = data.get("id")
            if search_id:
                with contextlib.suppress(httpx.HTTPError):
                    client.delete(
                        f"{base_url}/_eql/search/{quote(str(search_id), safe='')}",
                        headers={"Authorization": f"ApiKey {api_key}"},
                    )
            raise ValueError("Elastic EQL search returned incomplete or timed-out results")
        if data.get("shard_failures"):
            raise ValueError("Elastic EQL search reported shard failures")
        hits = data.get("hits")
        if not isinstance(hits, dict):
            raise ValueError("Elastic EQL search returned no hits object")
        if ("sequences" in hits) == ("events" in hits):
            raise ValueError("Elastic EQL search returned missing or ambiguous matches")
        rows = hits.get("sequences") if "sequences" in hits else hits.get("events")
        if not isinstance(rows, list) or not all(isinstance(row, dict) for row in rows):
            raise ValueError("Elastic EQL search returned malformed hits")
        if "sequences" in hits and not all(isinstance(row.get("events"), list) for row in rows):
            raise ValueError("Elastic EQL search returned malformed sequences")
        search_id = str(data.get("id") or f"eql:{search_index.strip()}")
        return BackendSearchResult(events=rows, search_id=search_id)

    def _live_index(self, ingest_index: str) -> str:
        configured_index = self.env.get("ELASTIC_INDEX", "").strip()
        if not configured_index:
            return ingest_index or elastic_ingest_index(self.workspace)
        if (
            ingest_index
            and "*" not in configured_index
            and ingest_index not in {part.strip() for part in configured_index.split(",")}
        ):
            return f"{configured_index},{ingest_index}"
        return configured_index

    def verify_live(
        self,
        request: LiveRequest,
        limits: PollingLimits,
        notes: list[str],
    ) -> LiveEvidence:
        ingest_index = ""
        forwarded = False
        if request.events and request.forward_telemetry:
            try:
                ingest_index = elastic_ingest_index(self.workspace)
            except Exception as exc:
                notes.append(f"SIEM telemetry forwarding error: {exc}")
            else:
                forwarded = self.forward_live(request, notes)
        correlated = note_uncorrelated(forwarded, request, notes)
        evidence = LiveEvidence(request.query.strip())
        kibana_url = self.env.get("KIBANA_URL", "").strip().rstrip("/")
        if correlated and not kibana_url:
            notes.append(
                "Alert verification unavailable: configure KIBANA_URL for Elastic Detection Engine alert proof."
            )

        try:
            search_index = self._live_index(ingest_index)
            timestamp_field = self.timestamp_field
            window_start = (
                request.started - timedelta(seconds=60)
                if request.started
                else datetime.now(UTC) - timedelta(minutes=2)
            )
            verify_ssl = resolve_elastic_verify_ssl(self.env, host_url=self.url)
            kibana_verify_ssl = (
                resolve_elastic_verify_ssl(self.env, host_url=kibana_url)
                if kibana_url
                else verify_ssl
            )
            with (
                httpx.Client(verify=verify_ssl, timeout=15.0, trust_env=False) as client,
                (
                    contextlib.nullcontext(client)
                    if kibana_verify_ssl == verify_ssl
                    else httpx.Client(verify=kibana_verify_ssl, timeout=15.0, trust_env=False)
                ) as kibana,
            ):

                def search(_budget: PollBudget) -> BackendSearchResult:
                    return self.search(
                        client,
                        elastic_url=self.url,
                        api_key=self.api_key,
                        search_index=search_index,
                        query=evidence.query,
                        timestamp_field=timestamp_field,
                        start_dt=window_start,
                        end_dt=datetime.now(UTC) + timedelta(seconds=5),
                    )

                def alert(
                    name: str, _sid: str, started: datetime, ended: datetime
                ) -> AlertProof | None:
                    return alerts.find_elastic_fired_alert(
                        kibana,
                        kibana_url=kibana_url,
                        api_key=self.api_key,
                        rule_id=name,
                        query=request.deployed_query,
                        run_id=request.run_id,
                        hunt_id=request.hunt_id,
                        started=started,
                        ended=ended,
                    )

                self.poll_live(
                    request,
                    limits,
                    notes,
                    evidence,
                    search,
                    alert if correlated and kibana_url else None,
                    self._describe_match,
                    require_first_attempt=True,
                )
            self.finish_live(request, limits, evidence, notes)
        except Exception as exc:
            evidence.error = True
            notes.append(f"Elastic EQL / Detection Engine API exception: {exc}")
        return evidence

    @staticmethod
    def _describe_match(result: BackendSearchResult, latency: float) -> str:
        return (
            f"Candidate EQL search ({result.search_id}) matched {len(result.events)} event(s) "
            f"in {latency:.3f}s; this is not proof of alert firing."
        )

    def verify_lab(
        self,
        query: str,
        index: str,
        limits: PollingLimits,
        settle_sec: float,
        notes: list[str],
    ) -> BackendSearchResult:
        verify_ssl = resolve_elastic_verify_ssl(self.env, host_url=self.url)
        budget = start_lab_budget(limits, settle_sec)
        with httpx.Client(verify=verify_ssl, timeout=15.0, trust_env=False) as client:

            def search(_budget: PollBudget) -> BackendSearchResult:
                end = datetime.now(UTC) + timedelta(seconds=5)
                return self.search(
                    client,
                    elastic_url=self.url,
                    api_key=self.api_key,
                    search_index=index,
                    query=query,
                    timestamp_field=self.timestamp_field,
                    start_dt=end - timedelta(minutes=5),
                    end_dt=end,
                    limit=LAB_RESULT_LIMIT,
                )

            result = poll_lab(budget, limits, search, notes)
        notes.append(
            f"Elastic EQL search {result.search_id or '(none)'} matched {len(result.events)} event(s) "
            f"after {limits.attempts} attempt(s)."
        )
        return result
