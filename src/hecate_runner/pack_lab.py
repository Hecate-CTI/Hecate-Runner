"""Run fabricated controls against the generated EQL on one disposable Elastic node."""

from __future__ import annotations

import hashlib
import json
import logging
import signal
import subprocess
import threading
import time
import uuid
from collections import Counter
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any

import yaml
from hecate_agent.agents.llm.sigma.enterprise import EnterpriseRule

from hecate_runner.enterprise_controls import check_sigma, compare, composed_controls, corpus_key

log = logging.getLogger("hecate_runner.pack_lab")

IMAGE = "docker.elastic.co/elasticsearch/elasticsearch@sha256:413d8df69823e9f41f6008f025fcbaf31a5849ab9c74894731d7ded65543cd56"


def _docker(*args: str, data: str = "", timeout: int = 60) -> str:
    try:
        p = subprocess.run(
            ["docker", *args], input=data, text=True, capture_output=True, timeout=timeout
        )
    except subprocess.TimeoutExpired as e:
        raise RuntimeError(f"Docker {args[0]} timed out") from e
    if p.returncode:
        raise RuntimeError(f"Docker {args[0]} failed. Check the local image and Docker service.")
    return p.stdout.strip()


def _request(cid: str, path: str, body: str = "") -> dict[str, Any]:
    command = [
        "curl",
        "-fsS",
        "--noproxy",
        "*",
        "--max-time",
        "25",
        "http://127.0.0.1:9200/" + path,
    ]
    if body:
        command.extend(
            [
                "-H",
                "Content-Type: application/x-ndjson"
                if path.startswith("_bulk")
                else "Content-Type: application/json",
                "--data-binary",
                "@-",
            ]
        )
    return dict(json.loads(_docker("exec", "-i", cid, *command, data=body)))


def _check(cid: str, queries: dict[str, str], rows: list[dict[str, Any]], host: str) -> None:
    lines = []
    for r in rows:
        lines.extend(
            [
                json.dumps({"create": {"_index": "controls", "_id": r["id"]}}),
                json.dumps({"@timestamp": "2026-01-01T00:00:00Z", **r["fields"]}),
            ]
        )
    result = _request(cid, "_bulk?refresh=true", "\n".join(lines) + "\n")
    if result.get("errors") is not False or len(result.get("items", [])) != len(rows):
        raise ValueError("Could not load all synthetic events")
    for code, q in queries.items():
        res = _request(
            cid,
            "controls/_eql/search",
            json.dumps({"query": q, "filter": {"term": {"host.id": host}}, "size": 1000}),
        )
        expected = Counter(r["id"] for r in rows if r["expected"] == code)
        hits = res.get("hits", {})
        if (
            not expected
            or res.get("is_partial") is not False
            or res.get("is_running") is not False
            or res.get("timed_out")
            or res.get("shard_failures")
            or res.get("error")
            or hits.get("total") != {"value": sum(expected.values()), "relation": "eq"}
            or Counter(e.get("_id") for e in hits.get("events", [])) != expected
        ):
            raise ValueError(f"Elastic evidence mismatch for {code}")


@contextmanager
def _node() -> Iterator[str]:
    # No ports, external networking, host mounts, credentials or customer events.
    name = f"hecate-pack-lab-{uuid.uuid4().hex}"
    target = name
    install_handler = threading.current_thread() is threading.main_thread()
    previous_sigterm: Any = None

    def _on_sigterm(signum: int, _frame: Any) -> None:
        raise SystemExit(128 + signum)

    if install_handler:
        previous_sigterm = signal.signal(signal.SIGTERM, _on_sigterm)
    failed = False
    try:
        cid = _docker(
            "create",
            "--name",
            name,
            "--pull=never",
            "--network=none",
            "--hostname=localhost",
            "-e",
            "network.host=127.0.0.1",
            "--memory=1500m",
            "--cpus=3",
            "--pids-limit=350",
            "--security-opt=no-new-privileges",
            "--label=hecate.pack-replay=synthetic",
            "-e",
            "discovery.type=single-node",
            "-e",
            "ES_JAVA_OPTS=-Xms512m -Xmx512m",
            "-e",
            "ingest.geoip.downloader.enabled=false",
            "-e",
            "xpack.ml.enabled=false",
            "-e",
            "xpack.security.enabled=false",
            IMAGE,
        )
        if cid:
            target = cid
        _docker("start", target)
        for _ in range(150):
            try:
                if _request(target, "").get("version", {}).get("number") == "8.17.4":
                    break
            except RuntimeError:
                if _docker("inspect", "--format={{.State.Running}}", target) != "true":
                    raise RuntimeError("Disposable Elastic node stopped during startup") from None
            time.sleep(2)
        else:
            raise RuntimeError("Disposable Elastic node unavailable")
        yield target
    except BaseException:
        failed = True
        raise
    finally:
        if install_handler:
            signal.signal(signal.SIGTERM, signal.SIG_IGN)
        try:
            _docker("rm", "-f", "-v", target)
        except (RuntimeError, OSError) as cleanup_exc:
            if failed:
                log.warning(
                    "Could not remove disposable Elastic container %s: %s", target, cleanup_exc
                )
            else:
                raise
        finally:
            if install_handler:
                signal.signal(signal.SIGTERM, previous_sigterm)


def _create_index(cid: str, name: str, fields: dict[str, Any]) -> None:
    _docker(
        "exec",
        "-i",
        cid,
        "curl",
        "-fsS",
        "--noproxy",
        "*",
        "-X",
        "PUT",
        "-H",
        "Content-Type: application/json",
        "--data-binary",
        "@-",
        "http://127.0.0.1:9200/" + name,
        data=json.dumps(
            {"settings": {"number_of_replicas": 0}, "mappings": {"properties": fields}}
        ),
    )


def _enterprise(cid: str, rules: list[EnterpriseRule], datasets: dict[str, dict[str, Any]]) -> None:
    for key, data in datasets.items():
        name = "controls-" + key.lower()
        fields = {k: {"type": "keyword"} for row in data["rows"] for k in row}
        fields["@timestamp"] = {"type": "date"}
        if "source.ip" in fields and "labels" not in data:
            fields["source.ip"] = {"type": "ip"}
        _create_index(cid, name, fields)
        lines = []
        for i, row in enumerate(data["rows"]):
            lines.extend([json.dumps({"create": {"_index": name, "_id": str(i)}}), json.dumps(row)])
        res = _request(cid, "_bulk?refresh=true", "\n".join(lines) + "\n")
        if res.get("errors") is not False or len(res.get("items", [])) != len(data["rows"]):
            raise ValueError(f"Could not load {key} synthetic controls")
        for rule in rules:
            if corpus_key(rule) != key:
                continue
            query = rule.eql
            if rule.code == "AD-02":
                query = query.replace("__IDENTITY__", '"S-1-5-21-101-202-303-1110"').replace(
                    "__SOURCES__", '"192.0.2.10"'
                )
            body = {"query": query, "filter": {"terms": data["scope"]}, "size": 1000}
            response = _request(cid, name + "/_eql/search", json.dumps(body))
            compare(rule, response, data["expected"][rule.code])


def replay_composed(candidates: list[dict[str, Any]]) -> dict[str, Any]:
    """Use the existing pack replay and exact event comparisons for mapped reports."""
    if not 1 <= len(candidates) <= 64:
        raise ValueError("Replay requires 1 to 64 mapped candidates per review")
    rules = []
    datasets = {}
    checks = {}
    for candidate in candidates:
        code = candidate["id"]
        rule = EnterpriseRule(
            code,
            code,
            candidate["title"],
            (),
            tuple(candidate["fields"]),
            candidate["eql"],
            yaml.safe_dump(candidate["sigma"], sort_keys=False, allow_unicode=True)
            if candidate["sigma"]
            else None,
        )
        controls = composed_controls(candidate)
        check_sigma(rule, controls, mapped=True)
        rules.append(rule)
        datasets[code] = controls
        checks[code] = {
            "eql_sha256": hashlib.sha256(rule.eql.encode()).hexdigest(),
            "sigma": "passed" if rule.sigma else "native sequence only",
            "controls": controls["labels"],
            "expected_ids": controls["expected"][code]["selected"],
        }
    replay({}, [], {}, rules=rules, datasets=datasets)
    return {
        "status": "synthetic_controls_passed",
        "release_eligible": False,
        "image": IMAGE,
        "scope": "Generated keyword examples and exact scoped event IDs. No independent holdout or representative telemetry.",
        "checks": checks,
    }


def replay(
    queries: dict[str, str],
    rows: list[dict[str, Any]],
    extra: dict[str, list[dict[str, Any]]],
    *,
    rules: list[EnterpriseRule] | None = None,
    datasets: dict[str, dict[str, Any]] | None = None,
) -> None:
    with _node() as cid:
        if rules:
            if not datasets or {corpus_key(r) for r in rules} != datasets.keys():
                raise ValueError("Missing enterprise controls")
            _enterprise(cid, rules, datasets)
        if not queries:
            return
        fields = {k: {"type": "keyword"} for r in rows for k in r["fields"]}
        fields["@timestamp"] = {"type": "date"}
        _create_index(cid, "controls", fields)
        standard = {code: q for code, q in queries.items() if code not in extra}
        if standard:
            _check(cid, standard, rows, "lin-a")
        for code, custom in extra.items():
            _check(cid, {code: queries[code]}, custom, code)
        if "LIN-01" in queries:
            cases = json.loads((Path(__file__).parent / "pack_data/ssh-writers.json").read_bytes())
            writer_rows = [
                {
                    "id": name,
                    "expected": "LIN-01" if expected else None,
                    "fields": {
                        "host.id": "lin-compare",
                        "host.os.type": "linux",
                        "event.category": "file",
                        "event.type": action,
                        "file.path": path,
                        "file.type": "file",
                        "process.executable": writer,
                    },
                }
                for name, path, writer, action, expected in cases
            ]
            if len(writer_rows) != 12 or sum(r["expected"] is not None for r in writer_rows) != 6:
                raise ValueError("Missing SSH writer controls")
            _check(cid, {"LIN-01": queries["LIN-01"]}, writer_rows, "lin-compare")
