"""SIEM query operations and their Slack messages."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal

from hecate_runner.siem_deployment import deploy_queries_for_hunt, undeploy_queries_for_hunt

QueryAction = Literal["deploy", "reconcile", "undeploy"]


@dataclass(frozen=True)
class QueryActionMessages:
    progress: str
    title: str
    live_mode: str
    example_target: str

    def mode(self, dry_run: bool) -> str:
        return "Simulated (Dry-Run)" if dry_run else self.live_mode


ACTION_MESSAGES: dict[QueryAction, QueryActionMessages] = {
    "deploy": QueryActionMessages(
        "Deploying queries",
        "🔍 SIEM & EDR Query Deployment",
        "Live API Push",
        "sentinel_kql",
    ),
    "reconcile": QueryActionMessages(
        "Reconciling SIEM drift",
        "🔄 SIEM Detection Reconciliation",
        "Live Push",
        "splunk_spl",
    ),
    "undeploy": QueryActionMessages(
        "Undeploying queries",
        "🗑️ SIEM & EDR Query Undeployment",
        "Live Teardown",
        "splunk_spl",
    ),
}


def run_query_action(
    operation: QueryAction,
    workspace: Path,
    hunt_id: str,
    *,
    dry_run: bool,
    target: str | None,
    actor: str,
) -> list[dict[str, Any]]:
    """Run the selected operation with the Slack identity recorded in its audit history."""
    if operation == "deploy":
        return deploy_queries_for_hunt(
            workspace, hunt_id, dry_run=dry_run, target=target, deployed_by=f"slack:{actor}"
        )
    if operation == "undeploy":
        return undeploy_queries_for_hunt(workspace, hunt_id, dry_run=dry_run, target=target)

    from hecate_runner.siem_drift import reconcile_hunt_queries

    return reconcile_hunt_queries(
        workspace, hunt_id, dry_run=dry_run, target=target, actor=f"slack:{actor}"
    )


def format_query_result(
    operation: QueryAction,
    hunt_id: str,
    *,
    mode: str,
    actor: str,
    results: list[dict[str, Any]],
) -> str:
    if not results:
        if operation == "reconcile":
            return f"No drifted or missing queries found for `{hunt_id}`."
        return f"⚠️ *No queries found for `{hunt_id}`* under `queries/{hunt_id}`."

    rows = []
    for result in results:
        icon = "✅" if result.get("ok") else "❌"
        status = result.get("status") or ("ok" if result.get("ok") else "error")
        target = result.get("target", "")
        if operation == "reconcile":
            filename = result.get("file", "")
            previous = result.get("previous_status") or "unknown"
            row = f"{icon} *{target}* (`{filename}`): `{previous}` ➔ `{status}`"
        else:
            row = f"{icon} *{target}:* `{status}`"
        if remote_id := result.get("remote_id"):
            row += f" (`{remote_id}`)"
        if warning := result.get("audit_warning"):
            row += f" ⚠️ {warning}"
        rows.append(row)

    title = ACTION_MESSAGES[operation].title
    return (
        f"*{title} for `{hunt_id}`*\n"
        f"*Mode:* `{mode}` | *Initiated by:* <@{actor}>\n\n" + "\n".join(rows)
    )
