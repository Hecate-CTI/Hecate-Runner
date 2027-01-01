"""Opt-in integration exercise. Run with python -m tests.elastic_backtest_lab.

Only the newly created node gets synthetic data. Credentials live in memory.
"""

from __future__ import annotations

import os
import secrets
import subprocess
import time
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from pathlib import Path
from tempfile import TemporaryDirectory

import httpx

from hecate_runner.backtest import backtest_hunt
from hecate_runner.elastic_backtest import ElasticBacktestProvider

IMAGE = "docker.elastic.co/elasticsearch/elasticsearch:8.17.4"
INDEX = "synthetic-hunt-lab"
SEQUENCE = 'sequence by host.id with maxspan=5m [process where process.name == "demo"] [file where file.name == "note"]'


def docker(*args: str, password: str = "") -> str:
    return subprocess.run(
        ["docker", *args],
        env={**os.environ, "ELASTIC_PASSWORD": password},
        check=True,
        capture_output=True,
        text=True,
        timeout=90,
    ).stdout.strip()


@contextmanager
def node() -> Iterator[dict[str, str]]:
    password = secrets.token_urlsafe(32)
    cid = docker(
        "create",
        "--pull=never",
        "--memory=1600m",
        "--cpus=2",
        "--pids-limit=360",
        "-p",
        "127.0.0.1::9200",
        "-e",
        "ELASTIC_PASSWORD",
        "-e",
        "discovery.type=single-node",
        "-e",
        "ingest.geoip.downloader.enabled=false",
        "-e",
        "ES_JAVA_OPTS=-Xms512m -Xmx512m",
        "-e",
        "xpack.ml.enabled=false",
        "-e",
        "xpack.security.enabled=true",
        "-e",
        "xpack.security.http.ssl.enabled=false",
        "-e",
        "xpack.security.authc.api_key.enabled=true",
        IMAGE,
        password=password,
    )
    try:
        docker("start", cid)
        endpoint = "http://" + docker("port", cid, "9200/tcp")
        if not endpoint.startswith("http://127.0.0.1:"):
            raise ValueError("Expected an isolated loopback port")
        with httpx.Client(
            base_url=endpoint, auth=("elastic", password), trust_env=False, timeout=20
        ) as admin:
            for _ in range(90):
                try:
                    if admin.get("/").status_code == 200:
                        break
                except httpx.RequestError:
                    pass
                time.sleep(1)
            else:
                raise RuntimeError("Elastic lab did not start")
            print("Elasticsearch", admin.get("/").json()["version"]["number"], flush=True)
            props = {
                name: {"type": "keyword"}
                for name in (
                    "event.category",
                    "event.type",
                    "host.id",
                    "user.name",
                    "process.name",
                    "file.name",
                    "network.direction",
                )
            }
            props["@timestamp"] = {"type": "date"}
            admin.put(
                "/" + INDEX,
                json={"settings": {"number_of_replicas": 0}, "mappings": {"properties": props}},
            ).raise_for_status()
            now = datetime.now(UTC) - timedelta(hours=1)
            for i in range(8):
                category = "file" if i % 2 else "process"
                doc = {
                    "@timestamp": (now + timedelta(seconds=i)).isoformat(),
                    "event.category": category,
                    "event.type": "creation" if i % 2 else "start",
                    "host.id": str(i // 2),
                    "user.name": "synthetic",
                    f"{category}.name": "note" if i % 2 else "demo",
                }
                admin.put(f"/{INDEX}/_doc/{i}?refresh=true", json=doc).raise_for_status()
            key = (
                admin.post(
                    "/_security/api_key",
                    json={
                        "name": "lab-read",
                        "expiration": "15m",
                        "role_descriptors": {
                            "reader": {
                                "cluster": [],
                                "indices": [{"names": [INDEX], "privileges": ["read"]}],
                            }
                        },
                    },
                )
                .raise_for_status()
                .json()["encoded"]
            )
        yield {"ELASTIC_URL": endpoint, "ELASTIC_INDEX": INDEX, "ELASTIC_API_KEY": key}
    finally:
        docker("rm", "-fv", cid)
        print("Removed disposable node.")


def exercise(config: dict[str, str], workspace: Path) -> None:
    folder = workspace / "queries" / "H-0101"
    folder.mkdir(parents=True)
    (folder / "demo.eql").write_text(SEQUENCE)
    report = backtest_hunt(
        "H-0101",
        workspace,
        provider=ElasticBacktestProvider(env_overrides=config),
        days=1,
        save=False,
    )
    rule = report.rules[0]
    print(
        f"read key | sequences={report.total_hits} hosts={len(rule.top_hosts)} accounts={len(rule.top_users)} verdict={report.verdict}"
    )
    assert (report.total_hits, len(rule.top_hosts), len(rule.top_users)) == (4, 4, 1), report.detail
    assert rule.top_users[0].count == 4


if __name__ == "__main__":
    with TemporaryDirectory() as folder, node() as settings:
        exercise(settings, Path(folder))
