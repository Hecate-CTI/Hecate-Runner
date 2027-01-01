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
            deadline = time.monotonic() + 240
            while time.monotonic() < deadline:
                try:
                    if admin.get("/").status_code == 200:
                        break
                except httpx.RequestError:
                    if docker("inspect", "--format", "{{.State.Running}}", cid) != "true":
                        raise RuntimeError(
                            "The disposable Elastic node exited during startup"
                        ) from None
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
            props["process.pid"] = {"type": "keyword"}  # incompatible on purpose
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


def exercise_reports(config: dict[str, str], workspace: Path) -> None:
    """Fake report, approval and prior lab records. All backtest replies come from Elastic."""
    import hashlib
    import json

    from typer.testing import CliRunner

    from hecate_runner.cli import app
    from hecate_runner.report_drafts import save_hunts, save_lab_result
    from hecate_runner.slack_bot import review_hunt

    (workspace / "hunts").mkdir(parents=True)
    cases = {
        "cannot run": "process where process.pid == 123",
        "no data": 'network where network.direction == "outbound"',
        "no matches": 'process where process.name == "absent"',
        "matches": SEQUENCE,
        "too noisy": 'file where file.name == "note"',
        "incomplete": SEQUENCE,
        "error": 'process where process.name == "demo"',
    }
    quote = "Synthetic fixture only."
    found = {
        "report_sha256": hashlib.sha256(quote.encode()).hexdigest(),
        "model": "fake",
        "prompt_sha256": "1" * 64,
        "hunts": [
            {
                "title": "Synthetic " + label,
                "query": query,
                "quote": quote,
                "parses": None,
                "parse_error": None,
                "unknown_fields": [],
                "quote_in_report": True,
            }
            for label, query in cases.items()
        ],
    }
    ids, _ = save_hunts(
        workspace,
        found,
        {"label": "public", "generated": "local", "models": {}, "cost_usd": 0},
        summarize=False,
    )
    for hid, (expected, text) in zip(ids, cases.items(), strict=True):
        save_lab_result(workspace, hid, text + "\n", "", events="fake prior acceptance fixture")
        reviewed = review_hunt(
            workspace, hid, approve=True, reviewer="Lab fixture", override="Synthetic fixture only."
        )
        assert reviewed["ok"]
        env = {**config, "HECATE_WORKSPACE": str(workspace), "PYTHON_DOTENV_DISABLED": "1"}
        if expected == "error":
            env["ELASTIC_INDEX"] = INDEX + "-outside-key-scope"
        args = [
            "backtest",
            hid,
            "--report-hunts",
            "--live",
            "--days",
            "1",
            "--max-daily-hits",
            "1" if expected == "too noisy" else "25",
            "--max-results",
            "2" if expected == "incomplete" else "20",
        ]
        run = CliRunner().invoke(app, args, env=env)
        if run.exception and not isinstance(run.exception, SystemExit):
            raise run.exception
        assert config["ELASTIC_API_KEY"] not in run.output
        print(run.output.splitlines()[0], flush=True)
        path = workspace / run.output.strip().split("Saved ")[-1]
        [row] = json.loads(path.read_text())["results"]
        assert row["status"] == expected
        if expected == "matches":
            assert (row["matches"], row["hosts"], row["accounts"]) == (4, 4, 1)
        if expected == "error":
            assert "403" in row["detail"]


if __name__ == "__main__":
    with TemporaryDirectory() as folder, node() as settings:
        exercise(settings, Path(folder))
        exercise_reports(settings, Path(folder) / "reports")
