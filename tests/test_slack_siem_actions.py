"""Verify Slack SIEM requests through the registered button and command handlers."""

from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path
from typing import Any
from unittest.mock import Mock

import pytest
from slack_bolt import App, BoltRequest, BoltResponse

from hecate_runner.config import Settings
from hecate_runner.deploy_safety import DeployBlockedError
from hecate_runner.slack_auth import SlackAction
from hecate_runner.slack_bot import SlackBotService

_BUTTONS = {
    "deploy": "hecate_deploy_queries",
    "reconcile": "hecate_reconcile_drift",
}
_THREAD = "1710000000.000100"


@pytest.fixture
def slack_service(tmp_path: Path) -> Iterator[SlackBotService]:
    app = App(token="xoxb-fake", signing_secret="fake", token_verification_enabled=False)
    service = SlackBotService(
        settings=Settings(
            hecate_workspace=tmp_path,
            slack_auth_enabled=True,
            slack_deploy_users=["U_LEAD"],
            slack_allowed_channels=["#soc"],
            siem_deploy_dry_run=True,
        ),
        app=app,
    )
    yield service
    service.close()


def _invoke(
    service: SlackBotService, surface: str, command: str, *, with_channel: bool = True
) -> list[dict[str, Any]]:
    body: dict[str, Any]
    if surface == "button":
        body = {
            "type": "block_actions",
            "actions": [{"action_id": _BUTTONS[command], "value": "h-0104"}],
            "user": {"id": "U_LEAD", "name": "display-name"},
            "message": {"ts": _THREAD},
        }
        if with_channel:
            body["channel"] = {"id": "C1", "name": "soc"}
        callback = "say"
    else:
        body = {
            "command": "/hecate",
            "text": f"{command} h-0104 SPLUNK_SPL",
            "user_id": "U_LEAD",
            "user_name": "display-name",
        }
        if with_channel:
            body.update(channel_id="C1", channel_name="soc")
        callback = "respond"

    request = BoltRequest(body=body, mode="socket_mode")
    listener = next(
        item
        for item in service.app._listeners
        if item.matches(req=request, resp=BoltResponse(status=200))
    )
    ack, reply = Mock(), Mock()
    listener.ack_function(ack=ack, body=body, **{callback: reply})
    service._hitl_executor.shutdown(wait=True)
    ack.assert_called_once_with()
    replies = [call.kwargs for call in reply.call_args_list]
    if surface == "button":
        assert all(message.get("thread_ts") == _THREAD for message in replies)
    return replies


@pytest.mark.parametrize("surface", ["button", "slash"])
def test_deploy_uses_authorized_identity_and_reports_version_warning(
    slack_service: SlackBotService,
    monkeypatch: pytest.MonkeyPatch,
    surface: str,
) -> None:
    slack_service.settings.siem_deploy_dry_run = False
    warning = "Live deployment succeeded, but its query version could not be recorded."
    deploy = Mock(
        return_value=[
            {"ok": True, "target": "splunk_spl", "status": "deployed", "audit_warning": warning}
        ]
    )
    monkeypatch.setattr("hecate_runner.slack_siem_actions.deploy_queries_for_hunt", deploy)

    replies = _invoke(slack_service, surface, "deploy")

    deploy.assert_called_once_with(
        slack_service.settings.hecate_workspace,
        "H-0104",
        dry_run=False,
        target="splunk_spl" if surface == "slash" else None,
        deployed_by="slack:U_LEAD",
    )
    (decision,) = slack_service.authorizer.audit_log
    assert decision.allowed
    assert decision.action == SlackAction.DEPLOY
    assert decision.actor == "U_LEAD"
    assert warning in replies[-1]["text"]
    assert "<@U_LEAD>" in replies[-1]["text"]


@pytest.mark.parametrize("surface", ["button", "slash"])
def test_deploy_rejects_missing_channel_when_allowlist_is_set(
    slack_service: SlackBotService,
    monkeypatch: pytest.MonkeyPatch,
    surface: str,
) -> None:
    deploy = Mock()
    monkeypatch.setattr("hecate_runner.slack_siem_actions.deploy_queries_for_hunt", deploy)

    replies = _invoke(slack_service, surface, "deploy", with_channel=False)

    deploy.assert_not_called()
    assert len(replies) == 1
    assert "not in allowed channels" in replies[0]["text"]
    (decision,) = slack_service.authorizer.audit_log
    assert not decision.allowed


@pytest.mark.parametrize("surface", ["button", "slash"])
def test_deploy_surfaces_live_gate_failure(
    slack_service: SlackBotService,
    monkeypatch: pytest.MonkeyPatch,
    surface: str,
) -> None:
    slack_service.settings.siem_deploy_dry_run = False
    deploy = Mock(side_effect=DeployBlockedError("H-0104", ["status=planning"]))
    monkeypatch.setattr("hecate_runner.slack_siem_actions.deploy_queries_for_hunt", deploy)

    replies = _invoke(slack_service, surface, "deploy")

    assert "Live deploy blocked" in replies[-1]["text"]
    assert "status=planning" in replies[-1]["text"]
    assert deploy.call_args.kwargs["dry_run"] is False


@pytest.mark.parametrize(
    ("surface", "command"),
    [
        ("button", "reconcile"),
        ("slash", "reconcile"),
        ("slash", "reconcile-queries"),
    ],
)
def test_reconcile_reports_unsuccessful_repair_with_actor(
    slack_service: SlackBotService,
    monkeypatch: pytest.MonkeyPatch,
    surface: str,
    command: str,
) -> None:
    reconcile = Mock(
        return_value=[
            {
                "ok": False,
                "target": "splunk_spl",
                "file": "q.spl",
                "previous_status": "missing_remote",
                "status": "drift_detected",
            }
        ]
    )
    monkeypatch.setattr("hecate_runner.siem_drift.reconcile_hunt_queries", reconcile)

    replies = _invoke(slack_service, surface, command)

    assert reconcile.call_args.kwargs["actor"] == "slack:U_LEAD"
    assert "❌" in replies[-1]["text"]
    assert "`missing_remote` ➔ `drift_detected`" in replies[-1]["text"]


def test_undeploy_keeps_target_and_dry_run(
    slack_service: SlackBotService,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    undeploy = Mock(return_value=[{"ok": True, "target": "splunk_spl", "status": "dry_run"}])
    monkeypatch.setattr("hecate_runner.slack_siem_actions.undeploy_queries_for_hunt", undeploy)

    replies = _invoke(slack_service, "slash", "undeploy")

    undeploy.assert_called_once_with(
        slack_service.settings.hecate_workspace, "H-0104", dry_run=True, target="splunk_spl"
    )
    assert "SIEM & EDR Query Undeployment" in replies[-1]["text"]
