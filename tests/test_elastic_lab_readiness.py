"""The disposable lab must report readiness without an embedded admin password."""

from pathlib import Path

import yaml


def test_elasticsearch_readiness_stays_internal_and_credential_free() -> None:
    path = Path(__file__).resolve().parents[1] / "deploy/elastic-lab/docker-compose.yml"
    services = yaml.safe_load(path.read_text())["services"]
    node = services["elasticsearch"]
    env = dict(entry.split("=", 1) for entry in node["environment"])
    port = env["readiness.port"]
    assert port == "9399"
    assert node["healthcheck"]["test"] == [
        "CMD",
        "/bin/bash",
        "-c",
        f"exec 3<>/dev/tcp/127.0.0.1/{port}",
    ]
    assert node["ports"] == ["127.0.0.1:9200:9200"]
    assert env["xpack.security.enabled"] == "true"
    assert services["kibana"]["depends_on"]["elasticsearch"]["condition"] == "service_healthy"
