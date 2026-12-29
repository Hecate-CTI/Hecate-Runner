"""Run fabricated controls against the generated EQL on one disposable Elastic node."""

from __future__ import annotations

import json
import subprocess
import time
from collections import Counter
from pathlib import Path
from typing import Any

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


def replay(
    queries: dict[str, str], rows: list[dict[str, Any]], extra: dict[str, list[dict[str, Any]]]
) -> None:
    # No ports, external networking, host mounts, credentials or customer events.
    cid = _docker(
        "create",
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
    try:
        _docker("start", cid)
        for _ in range(150):
            try:
                if _request(cid, "").get("version", {}).get("number") == "8.17.4":
                    break
            except RuntimeError:
                if _docker("inspect", "--format={{.State.Running}}", cid) != "true":
                    raise RuntimeError("Disposable Elastic node stopped during startup") from None
            time.sleep(2)
        else:
            raise RuntimeError("Disposable Elastic node unavailable")
        fields = {k: {"type": "keyword"} for r in rows for k in r["fields"]}
        fields["@timestamp"] = {"type": "date"}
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
            "http://127.0.0.1:9200/controls",
            data=json.dumps(
                {"settings": {"number_of_replicas": 0}, "mappings": {"properties": fields}}
            ),
        )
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
    finally:
        _docker("rm", "-f", "-v", cid)
