"""Labels on Runner inputs, and what happens to private ones."""

from __future__ import annotations

import ast
import json
import os
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest
from hecate_agent.core import data_rules
from typer.testing import CliRunner

import hecate_runner
from hecate_runner.cti import CTIItem, FileQueueProvider
from hecate_runner.data_labels import (
    hunt_label,
    label_hunt_public,
    label_text_public,
    stricter_hunt,
)

PACKAGE = Path(hecate_runner.__file__).parent

HUNT = "---\nhunt_id: H-0001\n{label}title: x\n---\n\n# H-0001\n"


def test_an_item_is_private_until_a_person_labels_it(tmp_path):
    assert CTIItem(content="report").data_label == "private"
    queue = FileQueueProvider(tmp_path)
    queue.spool("a report")
    assert queue.next_item().data_label == "private"
    label_text_public(tmp_path, "a report\n", "Dana")
    assert queue.next_item().data_label == "public"


def test_the_label_covers_the_text_the_person_saw(tmp_path):
    label_text_public(tmp_path, "a report", "Dana")
    queue = FileQueueProvider(tmp_path)
    queue.spool("a report, now with client hosts")
    assert queue.next_item().data_label == "private"


def test_a_feed_cannot_label_its_own_item(tmp_path):
    queue = FileQueueProvider(tmp_path)
    queue.spool(
        {
            "content": "report",
            "data_label": "public",
            "metadata": {"data_label": "public", "labelled_by": "Dana"},
        }
    )
    assert queue.next_item().data_label == "private"


def test_no_code_sets_public_without_a_name():
    """Only a person sets public, so only the two functions that need a name may."""
    for path in PACKAGE.rglob("*.py"):
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if isinstance(node, ast.keyword) and node.arg == "data_label":
                assert not isinstance(node.value, ast.Constant), f"{path}:{node.value.lineno}"


def test_the_label_command(tmp_path, monkeypatch):
    from hecate_runner.cli import app

    queue = tmp_path / "queue"
    queue.mkdir()
    (queue / "next.txt").write_text("a report\n")
    monkeypatch.setenv("HECATE_WORKSPACE", str(tmp_path))
    monkeypatch.setenv("HECATE_RUNNER_CTI_QUEUE_DIR", str(queue))
    run = CliRunner().invoke
    assert run(app, ["label", str(queue / "next.txt")]).exit_code != 0  # no name
    done = run(app, ["label", str(queue / "next.txt"), "--public-by", "Dana"])
    assert done.exit_code == 0, done.output
    assert FileQueueProvider(queue).next_item().data_label == "public"


# --- hunts --------------------------------------------------------------------


def test_an_old_hunt_without_a_label_is_private(tmp_path):
    assert hunt_label(tmp_path, "H-0001", HUNT.format(label="")) == "private"
    assert hunt_label(tmp_path, "H-0001", HUNT.format(label="data_label: public\n")) == "public"
    label_hunt_public(tmp_path, "H-0001", "Dana")
    assert hunt_label(tmp_path, "H-0001", HUNT.format(label="")) == "public"


def test_private_material_added_to_a_public_hunt_makes_it_private(tmp_path):
    label_hunt_public(tmp_path, "H-0001", "Dana")
    text = stricter_hunt(tmp_path, "H-0001", HUNT.format(label="data_label: public\n"), "private")
    assert "data_label: private" in text and "data_label: public" not in text
    assert hunt_label(tmp_path, "H-0001", text) == "private"


@pytest.mark.parametrize("publisher", ["github", "misp"])
def test_a_private_hunt_is_not_queued_for_publishing(publisher, tmp_path, monkeypatch):
    from hecate_runner import github_publisher, misp_publisher

    files = {"hunts/2026/Q4/H-0001.md": HUNT.format(label="data_label: private\n")}
    settings = SimpleNamespace(
        hecate_workspace=tmp_path,
        misp_publishing_enabled=True,
        misp_base_url="https://misp.example",
        misp_writer_api_key="x",
        misp_api_key="x",
    )
    module, call = (
        (github_publisher, lambda: github_publisher.enqueue_hunt(settings, "H-0001"))
        if publisher == "github"
        else (misp_publisher, lambda: misp_publisher.enqueue_misp_hunt(settings, "H-0001"))
    )
    name = "_snapshot_bundle" if publisher == "github" else "snapshot_hunt_artifacts"
    monkeypatch.setattr(module, name, lambda *_: (files, "digest"))
    monkeypatch.setattr(misp_publisher, "_writer_key", lambda _s: "x")
    with pytest.raises(data_rules.DataRuleError):
        call()


def test_slack_is_not_sent_a_private_job():
    from hecate_runner.notifications import SlackNotificationRouter

    class Client:
        def post(self, *_args, **_kwargs):
            raise AssertionError("Slack was contacted")

    router = SlackNotificationRouter.__new__(SlackNotificationRouter)
    router.settings = SimpleNamespace(slack_bot_token="x", slack_webhook_url="")
    router._client = Client()
    with data_rules.job("private"):
        ok, detail = router.post_message("#hunts", "client host found")
    assert not ok and "private" in detail


# --- client logs ----------------------------------------------------------------


def test_triage_of_client_logs_never_uses_the_cloud(tmp_path, monkeypatch):
    """Not even when the client approved cloud models for other private data."""
    from hecate_agent.core.llm_provider import LLMProvider

    from hecate_runner.execution.triage_agent import FindingTriageAgent

    class Cloud(LLMProvider):
        provider_name = "cloud"
        model = "cloud"

        def complete(self, messages, max_tokens=1, temperature=0.0, capability=""):
            raise AssertionError("client logs reached a cloud model")

    monkeypatch.setenv("HECATE_WORKSPACE", str(tmp_path))
    data_rules.approve_cloud("Dana", ["acme.example"])
    monkeypatch.setattr("hecate_agent.core.llm_router.create_router", lambda: Cloud())
    agent = FindingTriageAgent(settings=SimpleNamespace(hecate_workspace=tmp_path))
    assert agent._evaluate_llm("H-0001", "s", "elastic", [], {}, "hypothesis", []) is None


# --- workers ----------------------------------------------------------------------


def _worker(module: str, request: dict, workspace: Path) -> subprocess.CompletedProcess[str]:
    keep = {k: v for k, v in os.environ.items() if k in ("PATH", "HOME", "LANG")}
    return subprocess.run(
        [sys.executable, "-m", module],
        input=json.dumps(request),
        env={
            **keep,
            "HECATE_WORKSPACE": str(workspace),
            "HECATE_LLM_PROVIDER": "openai",
            "HECATE_LLM_BASE_URL": "http://cloud.example/v1",
            "HECATE_LOCAL_LLM_MODEL": "m",
            "HECATE_LOCAL_LLM_BASE_URL": "http://127.0.0.1:9",  # nothing listens here
        },
        cwd=workspace,
        capture_output=True,
        text=True,
        timeout=90,
    )


@pytest.mark.parametrize("label", ["private", None])
def test_a_worker_stops_when_the_local_model_fails(label, tmp_path):
    request = {
        "stage": "hypothesis",
        "arguments": {"threat_intel": "a report about powershell", "research_id": None},
    }
    if label:
        request["data_label"] = label
    done = _worker("hecate_runner.api_worker", request, tmp_path)
    reply = json.loads(done.stdout)
    assert reply["ok"] is False
    assert reply["data"]["label"] == "private"
    assert "Nothing was sent to the cloud" in reply["data"]["failure"]
    calls = (tmp_path / ".hecate" / "data-calls.jsonl").read_text()
    assert "cloud.example" not in calls


def test_the_evidence_worker_does_not_fetch_for_a_private_item(tmp_path):
    done = _worker(
        "hecate_runner.source_evidence_worker",
        {"url": "https://client.example/report", "indicators": {}, "data_label": "private"},
        tmp_path,
    )
    reply = json.loads(done.stdout)
    assert reply["data"]["label"] == "private"
    assert "not contacted" in reply["evidence"]["error"]


def test_no_module_uses_a_pool_that_drops_the_label():
    allowed = {
        # No job runs here: health checks, feed polling, the client's SIEM audit,
        # and Slack's own queue, whose jobs set their label when they start.
        "integration_checks.py",
        "siem_drift.py",
        "slack_bot.py",
        "rss.py",
    }
    found = {
        path.name
        for path in PACKAGE.rglob("*.py")
        if "ThreadPoolExecutor"
        in path.read_text(encoding="utf-8").replace("LabelledThreadPoolExecutor", "")
    }
    assert found <= allowed
