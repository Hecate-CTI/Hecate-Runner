"""Synchronous read-only Elastic requests for backtest. No async jobs or cleanup API."""

from __future__ import annotations

import re
import ssl
from typing import Any
from urllib.parse import urlsplit

import httpx
from hecate_agent.core.data_rules import client_system

from hecate_runner.query_execution import (
    ElasticQueryProvider,
    ProposedQuery,
    QueryResult,
    validate_guardrails,
)


def _valid_index_part(part: str) -> bool:
    """Allow an optional remote cluster and exclusions, never a path or API route."""
    cluster, separator, index = part.removeprefix("-").partition(":")
    if not separator:
        index = cluster
    elif cluster in {".", ".."} or not re.fullmatch(r"[A-Za-z0-9.*][A-Za-z0-9.*_-]*", cluster):
        return False
    else:
        index = index.removeprefix("-")
    return index not in {".", ".."} and bool(re.fullmatch(r"[a-z0-9.*][a-z0-9.*_-]*", index))


class IncompleteSearchError(Exception):
    """A partial answer cannot establish a clean backtest."""


class ElasticBacktestProvider(ElasticQueryProvider):
    """Restrict the Elastic adapter to a fixed index and bounded reads."""

    def _validate_config(self, env: dict[str, str]) -> None:
        super()._validate_config(env)
        url = urlsplit(env["ELASTIC_URL"])
        if (
            url.path not in ("", "/")
            or not url.hostname
            or "@" in url.netloc
            or (url.scheme != "https" and url.hostname not in {"localhost", "127.0.0.1", "::1"})
            or not all(_valid_index_part(part) for part in env["ELASTIC_INDEX"].split(","))
            or not re.fullmatch(r"[@\w.-]+", env.get("ELASTIC_TIMESTAMP_FIELD", "@timestamp"))
            or not env["ELASTIC_API_KEY"].strip()
        ):
            raise ValueError("Invalid Elastic backtest settings")

    def _post(
        self,
        route: str,
        query: ProposedQuery,
        *,
        fields: tuple[str, ...] = (),
        filters: tuple[dict[str, Any], ...] = (),
    ) -> dict[str, Any]:
        if route not in {"_eql/search", "_search", "_field_caps"}:
            raise ValueError("Only search and field capabilities are allowed")
        if not 1 <= self.timeout_sec <= 60 or validate_guardrails(
            query,
            max_time_range_days=min(self.max_time_range_days, 90),
            max_limit=min(self.max_limit, 10000),
        ):
            raise ValueError("Invalid backtest limits")
        env = self._environment()
        self._validate_config(env)
        endpoint, body, headers, params = self._request(query, env)
        # With a wait timeout Elastic may persist an async job. Use a synchronous
        # request with an HTTP timeout instead. Never follow a returned job ID.
        body.pop("wait_for_completion_timeout")
        body["query"] = query.query_text
        window = body["filter"]
        if route == "_field_caps":
            if not 1 <= len(fields) <= 256 or any(not re.fullmatch(r"[@\w.-]+", f) for f in fields):
                raise ValueError("Expected bounded explicit field names")
            params = {"fields": ",".join(fields)}
            body = {"index_filter": window}
        elif route == "_search":
            body = {
                "size": 0,
                "track_total_hits": 1,
                "timeout": f"{self.timeout_sec}s",
                "query": {"bool": {"filter": [window, *filters]}},
            }
        endpoint = endpoint.removesuffix("_eql/search") + route
        ca = env.get("ELASTIC_CA_CERT")
        context = ssl.create_default_context(cafile=ca) if ca else True
        with httpx.Client(
            timeout=self.timeout_sec, trust_env=False, verify=context, follow_redirects=False
        ) as client:
            response = client.post(endpoint, headers=headers, json=body, params=params)
            response.raise_for_status()
            data = response.json()
        if not isinstance(data, dict) or "error" in data:
            raise ValueError("Invalid response")
        if any(
            data.get(k)
            for k in (
                "is_running",
                "is_partial",
                "timed_out",
                "shard_failures",
                "failures",
                "terminated_early",
            )
        ) or data.get("_shards", {}).get("failed"):
            raise IncompleteSearchError
        return data

    def _search(self, query: ProposedQuery) -> QueryResult:
        data = self._post("_eql/search", query)
        if data.get("is_partial") is not False or data.get("is_running") is not False:
            raise IncompleteSearchError
        rows, kind = self._parse(data)
        total = data["hits"].get("total")
        if total is not None and (total.get("relation") != "eq" or total.get("value") != len(rows)):
            raise IncompleteSearchError
        if len(rows) > query.limit or (
            kind == "sequences"
            and any(
                not row["events"] or not all(isinstance(e, dict) for e in row["events"])
                for row in rows
            )
        ):
            raise IncompleteSearchError
        return QueryResult("executed", self.name, row_count=len(rows), events=rows, detail=kind)

    @client_system()
    def execute(self, query: ProposedQuery) -> QueryResult:
        try:
            return self._search(query)
        except (IncompleteSearchError, httpx.TimeoutException):
            return QueryResult(
                "error",
                self.name,
                coverage="incomplete",
                detail="Partial, timed out or unfinished Elastic search",
            )
        except httpx.HTTPStatusError as exc:
            return self._http_error(exc.response, query)
        except (httpx.RequestError, OSError):
            return QueryResult(
                "error", self.name, detail="Elastic connection failed. Check endpoint and TLS."
            )
        except (ValueError, KeyError, TypeError, AttributeError):
            return QueryResult(
                "error", self.name, detail="Invalid backtest settings, limits or Elastic response"
            )
