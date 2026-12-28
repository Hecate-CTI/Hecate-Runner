"""Shared SIEM query deployment, removal, and synchronization."""

from __future__ import annotations

import logging
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from hecate_runner import deploy_safety, siem_history, siem_targets
from hecate_runner.work_locks import siem_mutate_lock
from hecate_runner.workspace_paths import (
    normalize_hunt_id,
    query_directory,
    read_artifact,
    workspace_path,
)

log = logging.getLogger(__name__)


def _load_workspace_dotenv(workspace: Path) -> None:
    try:
        from dotenv import load_dotenv

        load_dotenv(override=False)
        load_dotenv(workspace / ".env", override=False)
    except ImportError:
        pass


@dataclass(frozen=True)
class QuerySnapshot:
    """The query and its deployment identity captured from a workspace file."""

    path: Path
    target: str
    title: str
    text: str


def load_hunt_queries(
    workspace: Path,
    hunt_id: str,
    *,
    dry_run: bool,
    target: str | None,
    role: str,
    skip_dotenv: bool = False,
) -> list[QuerySnapshot]:
    """Resolve safe query files for ``hunt_id``, skipping unconfigured live wildcard targets."""
    if not skip_dotenv:
        _load_workspace_dotenv(workspace)
    query_dir = query_directory(Path(workspace), hunt_id)

    if not query_dir.exists() or query_dir.is_symlink() or not query_dir.is_dir():
        log.warning("Query directory not found or unsafe for %s at %s", hunt_id, query_dir)
        return []

    expected_root = workspace_path(Path(workspace), "queries").resolve()
    if not query_dir.resolve().is_relative_to(expected_root):
        raise ValueError(f"Query directory escapes queries root: {query_dir}")

    entries: list[QuerySnapshot] = []
    filter_configured = (
        not dry_run and target is None and siem_targets.should_filter_wildcard_targets(role=role)
    )
    for q_file in sorted(query_dir.iterdir()):
        if q_file.is_symlink():
            raise ValueError(f"Refusing symlinked query file: {q_file}")
        if not q_file.is_file():
            continue
        tgt = siem_targets.QUERY_TARGET_BY_SUFFIX.get(q_file.suffix.lower())
        if not tgt:
            continue
        if target and target.lower() != tgt.lower():
            continue
        if filter_configured and not siem_targets.target_has_credentials(tgt, role=role):
            continue

        q_text = read_artifact(q_file, workspace).strip()
        title = q_file.stem.replace("__", " - ").replace("_", " ").title()
        entries.append(QuerySnapshot(q_file, tgt, title, q_text))

    return entries


def deploy_queries_for_hunt(
    workspace: Path,
    hunt_id: str,
    dry_run: bool = True,
    target: str | None = None,
    *,
    deployed_by: str = "system",
) -> list[dict[str, Any]]:
    """Deploy hunt queries and record successful live versions from the submitted text."""
    from hecate_agent.api import get_query_deployer

    results: list[dict[str, Any]] = []
    with siem_mutate_lock(workspace, dry_run=dry_run):
        if not dry_run:
            deploy_safety.assert_live_deploy_allowed(workspace, hunt_id)
        entries = load_hunt_queries(
            workspace, hunt_id, dry_run=dry_run, target=target, role="write"
        )
        if not entries:
            return []

        with get_query_deployer() as deployer:
            for query in entries:
                res = deploy_query_snapshot(query, hunt_id, dry_run=dry_run, deployer=deployer)
                result = _query_result(query, res)
                if not dry_run and result["ok"]:
                    _record_deployed_query(workspace, hunt_id, query.text, deployed_by, result)
                results.append(result)

    return results


def _query_result(
    query: QuerySnapshot,
    response: dict[str, Any],
) -> dict[str, Any]:
    return {
        "file": query.path.name,
        "target": query.target,
        "status": response.get("status"),
        "ok": response.get("ok", False),
        "remote_id": response.get("remote_id"),
        "detail": response.get("detail", ""),
        "request_summary": response.get("request_summary", {}),
    }


def _record_deployed_query(
    workspace: Path,
    hunt_id: str,
    query: str,
    deployed_by: str,
    result: dict[str, Any],
) -> None:
    try:
        result["query_version"] = siem_history.record_query_version(
            workspace,
            hunt_id=normalize_hunt_id(hunt_id),
            target=result["target"],
            file_name=result["file"],
            query_content=query,
            remote_id=result["remote_id"] or "",
            deployed_by=deployed_by,
        )
    except Exception:
        log.exception(
            "Deployed %s %s to %s but could not record its query version",
            hunt_id,
            result["file"],
            result["target"],
        )
        warning = "Live deployment succeeded, but its query version could not be recorded."
        result["audit_warning"] = warning
        result["detail"] = " ".join(part for part in (result["detail"], warning) if part)


def undeploy_queries_for_hunt(
    workspace: Path,
    hunt_id: str,
    dry_run: bool = True,
    target: str | None = None,
) -> list[dict[str, Any]]:
    """Undeploy or simulate teardown of hunt queries from target SIEM/EDR platforms."""
    entries = load_hunt_queries(workspace, hunt_id, dry_run=dry_run, target=target, role="write")
    if not entries:
        return []

    from hecate_agent.api import get_query_deployer, undeploy_transpiled_query

    results: list[dict[str, Any]] = []
    with siem_mutate_lock(Path(workspace), dry_run=dry_run):
        with get_query_deployer() as deployer:
            for query in entries:
                res = undeploy_transpiled_query(
                    target=query.target,
                    hunt_id=hunt_id,
                    title=query.title,
                    query=query.text,
                    dry_run=dry_run,
                    deployer=deployer,
                )
                results.append(_query_result(query, res))

        # Live undeploy does not touch local query files; drop the hunt's watermark so
        # audit-siem cannot reuse a stale in_sync cache for remotes that are now gone.
        if not dry_run and any(r.get("ok") for r in results):
            try:
                siem_history.invalidate_hunt_drift_watermark(workspace, hunt_id)
            except Exception as exc:
                log.warning("Could not invalidate drift watermark for %s: %s", hunt_id, exc)

    return results


def sync_queries_for_hunt(
    workspace: Path,
    hunt_id: str,
    dry_run: bool = True,
    target: str | None = None,
    *,
    deployer: Any | None = None,
    skip_dotenv: bool = False,
) -> list[dict[str, Any]]:
    """Verify synchronization and detect drift for hunt queries against target SIEM/EDR."""
    entries = load_hunt_queries(
        workspace, hunt_id, dry_run=dry_run, target=target, role="read", skip_dotenv=skip_dotenv
    )
    if not entries:
        return []

    def _run_with(active_deployer: Any) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        for query in entries:
            res = sync_query_snapshot(query, hunt_id, dry_run=dry_run, deployer=active_deployer)
            out.append(
                {
                    **_query_result(query, res),
                    "local_query": res.get("local_query", ""),
                    "remote_query": res.get("remote_query"),
                    "drift_diff": res.get("drift_diff"),
                }
            )
        return out

    if deployer is not None:
        return _run_with(deployer)

    from hecate_agent.api import get_query_deployer

    with get_query_deployer() as owned_deployer:
        return _run_with(owned_deployer)


def deploy_query_snapshot(
    query: QuerySnapshot,
    hunt_id: str,
    *,
    dry_run: bool,
    deployer: Any,
) -> dict[str, Any]:
    """Submit a captured query inside a deployment workflow's existing safety checks and lock."""
    from hecate_agent.api import deploy_transpiled_query

    return deploy_transpiled_query(
        target=query.target,
        query=query.text,
        hunt_id=hunt_id,
        title=query.title,
        dry_run=dry_run,
        deployer=deployer,
    )


def sync_query_snapshot(
    query: QuerySnapshot,
    hunt_id: str,
    *,
    dry_run: bool,
    deployer: Any,
) -> dict[str, Any]:
    """Compare the remote rule with the same query a repair would submit."""
    from hecate_agent.api import sync_transpiled_query

    return sync_transpiled_query(
        target=query.target,
        query=query.text,
        hunt_id=hunt_id,
        title=query.title,
        dry_run=dry_run,
        deployer=deployer,
    )
