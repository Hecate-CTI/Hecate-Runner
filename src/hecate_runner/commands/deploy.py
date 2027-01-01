"""CLI commands for SIEM & EDR query deployment, synchronization, decommissioning, and hunt lifecycle."""

from __future__ import annotations

import json
import logging
import os
import sys
from pathlib import Path
from typing import Annotated, Any, cast

import typer
from rich import box
from rich.console import Console
from rich.table import Table

from hecate_runner.config import Settings
from hecate_runner.lifecycle import get_hunt_lifecycle, set_hunt_lifecycle
from hecate_runner.siem_deployment import deploy_queries_for_hunt, sync_queries_for_hunt
from hecate_runner.siem_drift import decommission_hunt_queries
from hecate_runner.workspace_paths import list_query_hunt_ids, normalize_hunt_id, query_directory

log = logging.getLogger(__name__)
console = Console()


def _get_settings() -> Settings:
    cli_mod = sys.modules.get("hecate_runner.cli")
    if cli_mod and hasattr(cli_mod, "Settings"):
        return cast(Settings, cli_mod.Settings())
    return Settings()


def _require_hunt_id(hunt_id: str) -> str:
    """Normalize a hunt ID or exit with a clean CLI error."""
    try:
        return normalize_hunt_id(hunt_id)
    except ValueError:
        console.print(f"[red]Invalid hunt ID:[/red] {hunt_id!r}")
        raise typer.Exit(code=1) from None


def _append_github_step_summary(markdown: str) -> None:
    summary_env = os.environ.get("GITHUB_STEP_SUMMARY")
    if not summary_env:
        return
    summary_path = Path(summary_env)
    try:
        summary_path.parent.mkdir(parents=True, exist_ok=True)
        with summary_path.open("a", encoding="utf-8") as f:
            f.write(markdown if markdown.endswith("\n") else markdown + "\n")
    except OSError as exc:
        log.warning("Could not write GITHUB_STEP_SUMMARY (%s): %s", summary_path, exc)
        console.print(
            f"[yellow]Warning:[/yellow] could not write GITHUB_STEP_SUMMARY ({summary_path}): {exc}"
        )


def _print_jsonable(data: Any) -> None:
    """Pretty-print structured data for --verbose without crashing on Path/etc."""
    try:
        console.print_json(data=data)
    except (TypeError, ValueError):
        try:
            console.print_json(json.dumps(data, default=str))
        except Exception:
            console.print(str(data))


def deploy_queries_cmd(
    hunt_id: Annotated[
        str, typer.Argument(help="Hunt ID (e.g. H-0868) or 'all' to deploy all hunt queries.")
    ],
    dry_run: Annotated[
        bool,
        typer.Option(
            "--dry-run/--live", help="Simulate deployment (default) or push live via API."
        ),
    ] = True,
    target: Annotated[
        str | None,
        typer.Option("--target", help="Specific target platform (e.g. sentinel_kql, splunk_spl)."),
    ] = None,
    github_step_summary: Annotated[
        bool,
        typer.Option(
            "--github-step-summary",
            help="Append deployment summary to GITHUB_STEP_SUMMARY.",
        ),
    ] = False,
    verbose: Annotated[
        bool,
        typer.Option(
            "--verbose", "-v", help="Show full contract payload schemas and HTTP endpoints."
        ),
    ] = False,
) -> None:
    """Deploy or simulate deployment of hunt queries to target SIEM and EDR platforms."""
    settings = _get_settings()
    queries_root = settings.hecate_workspace / "queries"
    if not queries_root.exists():
        console.print(f"[red]Queries root directory not found:[/red] {queries_root}")
        raise typer.Exit(code=1)

    target_hunts: list[str] = []
    if hunt_id.lower() == "all":
        target_hunts = list_query_hunt_ids(queries_root)
    else:
        clean_id = _require_hunt_id(hunt_id)
        target_dir = query_directory(settings.hecate_workspace, clean_id)
        if not target_dir.exists():
            console.print(f"[red]Query directory not found:[/red] {target_dir}")
            raise typer.Exit(code=1)
        target_hunts = [clean_id]

    table = Table(
        title="SIEM & EDR Query Deployment (All Hunts)"
        if hunt_id.lower() == "all"
        else f"SIEM & EDR Query Deployment for {hunt_id}",
        show_header=True,
        header_style="bold cyan",
    )
    table.add_column("Hunt ID")
    table.add_column("File")
    table.add_column("Target")
    table.add_column("Status")
    table.add_column("Remote ID")
    table.add_column("Detail")

    total_deployed = 0
    total_processed = 0
    all_deployments: list[tuple[str, dict[str, Any]]] = []

    from hecate_runner.deploy_safety import DeployBlockedError

    for h_id in target_hunts:
        try:
            deployments = deploy_queries_for_hunt(
                settings.hecate_workspace,
                h_id,
                dry_run=dry_run,
                target=target,
                deployed_by="cli",
            )
        except DeployBlockedError as exc:
            console.print(f"[red]Live deploy blocked for {h_id}:[/red] {'; '.join(exc.reasons)}")
            raise typer.Exit(code=1) from exc
        for res in deployments:
            total_processed += 1
            all_deployments.append((h_id, res))
            status_color = "green" if res.get("ok") else "red"
            table.add_row(
                h_id,
                str(res.get("file", "")),
                str(res.get("target", "")),
                f"[{status_color}]{res.get('status')}[/{status_color}]",
                str(res.get("remote_id") or ""),
                str(res.get("detail", "")),
            )
            if res.get("ok"):
                total_deployed += 1

    console.print(table)
    mode_str = "simulated (dry-run)" if dry_run else "live"
    console.print(
        f"[bold]{total_deployed}/{total_processed}[/bold] query(s) processed across {len(target_hunts)} hunt(s) in {mode_str} mode."
    )

    if verbose:
        for h_id, res in all_deployments:
            summary = res.get("request_summary")
            if summary:
                console.print(
                    f"\n[bold cyan]── Contract Payload: {h_id} / {res.get('target')} ({res.get('file')}) ──[/bold cyan]"
                )
                _print_jsonable(summary)

    if github_step_summary and "GITHUB_STEP_SUMMARY" in os.environ:
        md_lines = [
            f"## 🚀 SIEM Detection-as-Code Deployment ({mode_str})",
            "",
            f"> **Processed:** `{total_deployed}/{total_processed}` queries across `{len(target_hunts)}` hunt(s).",
            "",
            "| Hunt ID | File | Target | Status | Remote ID |",
            "| :--- | :--- | :--- | :--- | :--- |",
        ]
        for h_id, res in all_deployments[:30]:
            st = "✅ " + str(res.get("status")) if res.get("ok") else "❌ " + str(res.get("status"))
            md_lines.append(
                f"| `{h_id}` | `{res.get('file')}` | `{res.get('target')}` | {st} | `{(res.get('remote_id') or '')[:25]}` |"
            )
        if len(all_deployments) > 30:
            md_lines.append(
                f"| ... | *({len(all_deployments) - 30} additional queries deployed)* | | | |"
            )
        md_lines.append("")
        _append_github_step_summary("\n".join(md_lines) + "\n")


def decommission_queries_cmd(
    hunt_id: Annotated[
        str, typer.Argument(help="Hunt ID (e.g. H-0011) to decommission queries for, or 'all'.")
    ],
    dry_run: Annotated[
        bool,
        typer.Option(
            "--dry-run/--live",
            help="Simulate decommissioning (default) or delete live from remote SIEM APIs.",
        ),
    ] = True,
    target: Annotated[
        str | None,
        typer.Option("--target", help="Specific target platform (e.g. sentinel_kql, splunk_spl)."),
    ] = None,
    reason: Annotated[
        str,
        typer.Option(
            "--reason", "-r", help="Analyst rationale and sign-off for query decommissioning."
        ),
    ] = "Decommissioned via Query Lifecycle Management",
    actor: Annotated[
        str,
        typer.Option(
            "--actor", "-a", help="Analyst or system identifier signing off on decommissioning."
        ),
    ] = "analyst",
    retire_hunt: Annotated[
        bool,
        typer.Option(
            "--retire-hunt/--no-retire-hunt",
            help="Also transition hunt frontmatter lifecycle status to 'retired'.",
        ),
    ] = True,
    github_step_summary: Annotated[
        bool,
        typer.Option(
            "--github-step-summary",
            help="Append decommissioning summary to GITHUB_STEP_SUMMARY.",
        ),
    ] = False,
    verbose: Annotated[
        bool,
        typer.Option("--verbose", "-v", help="Show full HTTP request summaries."),
    ] = False,
) -> None:
    """Decommission and undeploy hunt queries from target SIEM & EDR platforms with audit provenance."""
    settings = _get_settings()
    clean_id = hunt_id if hunt_id.lower() == "all" else _require_hunt_id(hunt_id)
    summary = decommission_hunt_queries(
        workspace=settings.hecate_workspace,
        hunt_id=clean_id,
        dry_run=dry_run,
        target=target,
        reason=reason,
        actor=actor,
        retire_hunt=retire_hunt,
    )

    table = Table(
        title=f"SIEM Detection Query Decommissioning ({'All Hunts' if clean_id.lower() == 'all' else clean_id})",
        show_header=True,
        header_style="bold cyan",
    )
    table.add_column("Hunt ID")
    table.add_column("File")
    table.add_column("Target")
    table.add_column("Status")
    table.add_column("Remote ID")
    table.add_column("Provenance & Detail")

    for res in summary.get("results", []):
        st = str(res.get("status", ""))
        status_color = "green" if res.get("ok") else "red"
        table.add_row(
            str(res.get("hunt_id", "")),
            str(res.get("file", "")),
            str(res.get("target", "")),
            f"[{status_color}]{st}[/{status_color}]",
            str(res.get("remote_id") or ""),
            str(res.get("detail", "") or res.get("reason", "")),
        )

    console.print(table)
    mode_str = "simulated (dry-run)" if dry_run else "live"
    console.print(
        f"[bold]{summary.get('total_decommissioned', 0)}/{summary.get('total_queries', 0)}[/bold] query(s) "
        f"decommissioned across {summary.get('total_hunts', 1)} hunt(s) in {mode_str} mode "
        f"(sign-off: [cyan]{actor}[/cyan] — '{reason}')."
    )
    if not dry_run and retire_hunt:
        console.print("[bold green]✔ Hunt lifecycle status transitioned to 'retired'.[/bold green]")
    elif dry_run and retire_hunt:
        console.print("[dim](dry-run) Hunt lifecycle status would transition to 'retired'.[/dim]")

    if verbose:
        for res in summary.get("results", []):
            req_sum = res.get("request_summary")
            if req_sum:
                console.print(
                    f"\n[bold red]── Teardown Contract: {res.get('target')} ({res.get('file')}) ──[/bold red]"
                )
                _print_jsonable(req_sum)

    if github_step_summary and "GITHUB_STEP_SUMMARY" in os.environ:
        md_lines = [
            f"## 🧹 SIEM Detection Query Decommissioning ({mode_str})",
            "",
            f"> **Sign-off:** `{actor}` | **Reason:** {reason} | **Retired Hunt:** `{retire_hunt}`",
            "",
            "| Hunt ID | File | Target | Status | Remote ID |",
            "| :--- | :--- | :--- | :--- | :--- |",
        ]
        for res in summary.get("results", [])[:30]:
            st = "✅ " + str(res.get("status")) if res.get("ok") else "❌ " + str(res.get("status"))
            md_lines.append(
                f"| `{res.get('hunt_id')}` | `{res.get('file')}` | `{res.get('target')}` | {st} | `{(res.get('remote_id') or '')[:25]}` |"
            )
        md_lines.append("")
        _append_github_step_summary("\n".join(md_lines) + "\n")


def undeploy_queries_cmd(
    hunt_id: Annotated[str, typer.Argument(help="Hunt ID (e.g. H-0868) to undeploy queries for.")],
    dry_run: Annotated[
        bool,
        typer.Option(
            "--dry-run/--live", help="Simulate undeployment (default) or delete live via API."
        ),
    ] = True,
    target: Annotated[
        str | None,
        typer.Option("--target", help="Specific target platform (e.g. sentinel_kql, splunk_spl)."),
    ] = None,
    verbose: Annotated[
        bool,
        typer.Option("--verbose", "-v", help="Show full HTTP request summaries."),
    ] = False,
) -> None:
    """Undeploy/delete hunt queries from target SIEM and EDR platforms."""
    settings = _get_settings()
    clean_id = hunt_id if hunt_id.lower() == "all" else _require_hunt_id(hunt_id)
    summary = decommission_hunt_queries(
        workspace=settings.hecate_workspace,
        hunt_id=clean_id,
        dry_run=dry_run,
        target=target,
        reason="Undeployed via CLI command",
        actor="cli",
        retire_hunt=False,
    )

    table = Table(
        title=f"SIEM & EDR Query Undeployment for {hunt_id}",
        show_header=True,
        header_style="bold red",
    )
    table.add_column("File")
    table.add_column("Target")
    table.add_column("Status")
    table.add_column("Remote ID")
    table.add_column("Detail")

    for res in summary.get("results", []):
        status = str(res.get("status", ""))
        if status in {"undeployed", "not_found", "dry_run"}:
            status_color = (
                "green" if status == "undeployed" else ("cyan" if status == "not_found" else "blue")
            )
        else:
            status_color = "red"
        table.add_row(
            str(res.get("file", "")),
            str(res.get("target", "")),
            f"[{status_color}]{status}[/{status_color}]",
            str(res.get("remote_id") or ""),
            str(res.get("detail", "")),
        )

    console.print(table)
    mode_str = "simulated (dry-run)" if dry_run else "live"
    console.print(
        f"[bold]{summary.get('total_decommissioned', 0)}[/bold] query(s) processed in {mode_str} mode."
    )

    if verbose:
        for res in summary.get("results", []):
            req_sum = res.get("request_summary")
            if req_sum:
                console.print(
                    f"\n[bold red]── Teardown Contract: {res.get('target')} ({res.get('file')}) ──[/bold red]"
                )
                _print_jsonable(req_sum)


def hunt_lifecycle_cmd(
    hunt_id: Annotated[str, typer.Argument(help="Hunt ID (e.g. H-0011).")],
    status: Annotated[
        str | None,
        typer.Argument(
            help="Optional new lifecycle state: planning, testing, active, deprecated, retired."
        ),
    ] = None,
    reason: Annotated[
        str,
        typer.Option("--reason", "-r", help="Reason for lifecycle transition."),
    ] = "",
    actor: Annotated[
        str,
        typer.Option("--actor", "-a", help="Analyst or engineer performing transition."),
    ] = "analyst",
) -> None:
    """View or transition hunt lifecycle state (planning, testing, active, deprecated, retired)."""
    settings = _get_settings()
    clean_id = _require_hunt_id(hunt_id)

    if status:
        res = set_hunt_lifecycle(
            workspace=settings.hecate_workspace,
            hunt_id=clean_id,
            new_status=status,
            reason=reason,
            actor=actor,
        )
        if not res.get("ok"):
            console.print(f"[bold red]Lifecycle update failed:[/bold red] {res.get('error')}")
            raise typer.Exit(code=1)
        console.print(
            f"[bold green]✔ Hunt {clean_id} transitioned:[/bold green] "
            f"[dim]{res.get('previous_status')}[/dim] -> [bold cyan]{res.get('status')}[/bold cyan] "
            f"(by {actor}{f' — {reason}' if reason else ''})"
        )
        return

    # View current lifecycle
    lc = get_hunt_lifecycle(settings.hecate_workspace, clean_id)
    if not lc.get("found"):
        console.print(f"[bold red]Hunt not found:[/bold red] {clean_id}")
        raise typer.Exit(code=1)

    table = Table(
        title=f"Hunt Lifecycle Metadata: {hunt_id}",
        show_header=False,
        box=box.ROUNDED,
    )
    table.add_column("Property", style="bold cyan", width=22)
    table.add_column("Value")

    st = lc.get("status", "planning")
    if st == "active":
        st_color = "bold green"
    elif st == "retired":
        st_color = "bold cyan"
    elif st == "deprecated":
        st_color = "bold yellow"
    else:
        st_color = "bright_white"

    table.add_row("Hunt ID", clean_id)
    table.add_row("Title", str(lc.get("title", "")))
    table.add_row("Lifecycle Status", f"[{st_color}]{st}[/{st_color}]")
    table.add_row("Frontmatter Raw Status", str(lc.get("raw_status", "")))
    table.add_row("File Path", str(lc.get("path", "")))

    if lc.get("deprecated_at"):
        table.add_row("Deprecated At", str(lc.get("deprecated_at")))
        table.add_row("Deprecated By", str(lc.get("deprecated_by") or ""))
        table.add_row("Deprecation Reason", str(lc.get("deprecation_reason") or ""))

    if lc.get("retired_at"):
        table.add_row("Retired At", str(lc.get("retired_at")))
        table.add_row("Retired By", str(lc.get("retired_by") or ""))
        table.add_row("Retirement Reason", str(lc.get("retirement_reason") or ""))

    console.print(table)


def sync_queries_cmd(
    hunt_id: Annotated[
        str, typer.Argument(help="Hunt ID (e.g. H-0868) to sync check queries for.")
    ],
    dry_run: Annotated[
        bool,
        typer.Option("--dry-run/--live", help="Simulate sync check (default) or query live SIEM."),
    ] = True,
    target: Annotated[
        str | None,
        typer.Option("--target", help="Specific target platform (e.g. sentinel_kql, splunk_spl)."),
    ] = None,
    verbose: Annotated[
        bool,
        typer.Option("--verbose", "-v", help="Show query drift diffs and full summaries."),
    ] = False,
) -> None:
    """Check synchronization and detect query drift against target SIEM and EDR platforms."""
    settings = _get_settings()
    clean_id = _require_hunt_id(hunt_id)
    query_dir = query_directory(settings.hecate_workspace, clean_id)
    if not query_dir.exists():
        console.print(f"[red]Query directory not found:[/red] {query_dir}")
        raise typer.Exit(code=1)

    table = Table(
        title=f"SIEM & EDR Query Synchronization & Drift for {clean_id}",
        show_header=True,
        header_style="bold magenta",
    )
    table.add_column("File")
    table.add_column("Target")
    table.add_column("Status")
    table.add_column("Remote ID")
    table.add_column("Detail")

    syncs = sync_queries_for_hunt(
        settings.hecate_workspace,
        clean_id,
        dry_run=dry_run,
        target=target,
    )
    in_sync_count = 0
    drift_count = 0
    missing_count = 0

    for res in syncs:
        status = res.get("status", "")
        if status in {"in_sync", "dry_run"}:
            status_color = "green" if status == "in_sync" else "blue"
            if status == "in_sync":
                in_sync_count += 1
        elif status == "drift_detected":
            status_color = "yellow"
            drift_count += 1
        elif status == "missing_remote":
            status_color = "magenta"
            missing_count += 1
        else:
            status_color = "red"

        table.add_row(
            str(res.get("file", "")),
            str(res.get("target", "")),
            f"[{status_color}]{status}[/{status_color}]",
            str(res.get("remote_id") or ""),
            str(res.get("detail", "")),
        )

    console.print(table)
    mode_str = "simulated (dry-run)" if dry_run else "live"
    console.print(
        f"[bold]{len(syncs)}[/bold] query(s) evaluated in {mode_str} mode "
        f"([green]{in_sync_count} in sync[/green], "
        f"[yellow]{drift_count} drifted[/yellow], "
        f"[magenta]{missing_count} missing[/magenta])."
    )

    if verbose or drift_count > 0:
        for res in syncs:
            drift_diff = res.get("drift_diff")
            if drift_diff:
                console.print(
                    f"\n[bold yellow]── Query Drift Detected: {res.get('target')} ({res.get('file')}) ──[/bold yellow]"
                )
                console.print(drift_diff)
            elif verbose:
                summary = res.get("request_summary")
                if summary:
                    console.print(
                        f"\n[bold cyan]── Sync Request: {res.get('target')} ({res.get('file')}) ──[/bold cyan]"
                    )
                    _print_jsonable(summary)


def backtest_cmd(
    hunt_id: Annotated[
        str,
        typer.Argument(help="Hunt ID (e.g. H-0042) or 'all' to backtest all hunts with queries."),
    ],
    days: Annotated[
        int | None,
        typer.Option("--days", "-d", min=1, max=90, help="Historical lookback window in days."),
    ] = None,
    max_daily_hits: Annotated[
        float | None,
        typer.Option(
            "--max-daily-hits",
            min=0.0,
            help="Maximum average hits/day allowed before flagging a rule as noisy.",
        ),
    ] = None,
    provider: Annotated[
        str | None,
        typer.Option(
            "--provider",
            "-p",
            help="SIEM provider override (splunk, elastic, sentinel, crowdstrike, mock).",
        ),
    ] = None,
    dry_run: Annotated[
        bool | None,
        typer.Option(
            "--dry-run/--live",
            help="Validate query contracts only (--dry-run) or execute live read-only COUNT/sample backtests (--live).",
        ),
    ] = None,
    report_hunts: Annotated[
        bool,
        typer.Option(
            "--report-hunts",
            help="Check approved report EQL using --live and one ID, comma-separated IDs or all.",
        ),
    ] = False,
    show_events: Annotated[
        bool,
        typer.Option(
            "--show-events",
            help="Display selected fields from up to three matches per report hunt.",
        ),
    ] = False,
    max_results: Annotated[
        int | None, typer.Option("--max-results", min=1, max=10000, help="Report hunt match limit.")
    ] = None,
    timeout: Annotated[
        int,
        typer.Option("--timeout", min=1, max=60, help="Report hunt request timeout in seconds."),
    ] = 30,
    format: Annotated[
        str,
        typer.Option("--format", "-f", help="Output format: table, json, or markdown."),
    ] = "table",
    output_json: Annotated[
        Path | None,
        typer.Option("--output-json", help="Optional path to write JSON backtest report(s)."),
    ] = None,
    output_markdown: Annotated[
        Path | None,
        typer.Option("--output-markdown", "-o", help="Optional path to write Markdown report."),
    ] = None,
    fail_on_noisy: Annotated[
        bool,
        typer.Option(
            "--fail-on-noisy",
            help="Exit with code 1 if any evaluated hunt exceeds max_daily_hits or errors.",
        ),
    ] = False,
) -> None:
    """Run bounded historical production dry-run backtests and noise-gate checks."""
    from hecate_runner.backtest import backtest_hunt, render_backtest_markdown

    settings = _get_settings()
    if report_hunts:
        from hecate_runner.report_backtest import run_reports

        if dry_run is not False or provider not in (None, "elastic", "elastic_eql"):
            raise typer.BadParameter("Report hunts require explicit --live and Elastic.")
        if output_json or output_markdown or format != "table" or fail_on_noisy:
            raise typer.BadParameter("Report results are saved only in the private workspace.")
        run_reports(settings, hunt_id, days, max_daily_hits, max_results, timeout, show_events)
        return
    if show_events or max_results is not None or timeout != 30:
        raise typer.BadParameter("Use --report-hunts --live for report options.")
    dry_run = bool(dry_run)
    queries_root = settings.hecate_workspace / "queries"
    if not queries_root.exists():
        console.print(f"[red]Queries root directory not found:[/red] {queries_root}")
        raise typer.Exit(code=1)

    if hunt_id.lower() == "all":
        target_hunts = list_query_hunt_ids(queries_root)
    else:
        clean_id = _require_hunt_id(hunt_id)
        target_hunts = [clean_id]

    if not target_hunts:
        console.print("[yellow]No hunts with queries found to backtest.[/yellow]")
        return

    reports = [
        backtest_hunt(
            hid,
            settings.hecate_workspace,
            settings=settings,
            provider_name=provider,
            days=days,
            max_daily_hits=max_daily_hits,
            dry_run=dry_run,
            allow_mock=(provider or "").strip().lower() == "mock",
        )
        for hid in target_hunts
    ]

    if output_json is not None:
        payload = reports[0].to_dict() if len(reports) == 1 else [r.to_dict() for r in reports]
        output_json.parent.mkdir(parents=True, exist_ok=True)
        output_json.write_text(
            json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )

    md = render_backtest_markdown(reports)
    if output_markdown is not None:
        output_markdown.parent.mkdir(parents=True, exist_ok=True)
        output_markdown.write_text(md, encoding="utf-8")

    fmt = format.strip().lower()
    if fmt == "json":
        payload = reports[0].to_dict() if len(reports) == 1 else [r.to_dict() for r in reports]
        _print_jsonable(payload)
    elif fmt == "markdown":
        console.print(md)
    else:
        table = Table(
            title="Production Dry-Run Backtest & Noise Gate",
            show_header=True,
            header_style="bold cyan",
            box=box.ROUNDED,
        )
        table.add_column("Hunt ID", style="bold")
        table.add_column("Provider")
        table.add_column("Window", justify="right")
        table.add_column("Queries", justify="right")
        table.add_column("Total Hits", justify="right")
        table.add_column("Max Hits/Day", justify="right")
        table.add_column("Verdict")
        table.add_column("Detail")

        colors = {
            "clean": "green",
            "noisy": "yellow",
            "dry_run": "cyan",
            "no_queries": "dim",
            "unconfigured": "magenta",
            "error": "red",
        }
        for rep in reports:
            color = colors.get(rep.verdict, "white")
            table.add_row(
                rep.hunt_id,
                rep.provider,
                f"{rep.window_days}d",
                str(rep.queries_evaluated),
                str(rep.total_hits),
                str(rep.max_rule_daily_hit_rate),
                f"[{color}]{rep.verdict}[/{color}]",
                rep.detail,
            )
        console.print(table)

        for rep in reports:
            proposals = [(r.query_file, s) for r in rep.rules for s in r.exclusion_suggestions]
            if proposals:
                console.print(
                    f"\n[bold yellow]Exclusion proposals for {rep.hunt_id}:[/bold yellow]"
                )
                for q_file, sug in proposals:
                    console.print(
                        f"  • {q_file}: {sug.field} != {sug.value!r} "
                        f"({sug.sample_hits} hits, {sug.sample_share:.0%})"
                    )

    if fail_on_noisy and any(r.verdict in {"noisy", "error", "unconfigured"} for r in reports):
        raise typer.Exit(code=1)
