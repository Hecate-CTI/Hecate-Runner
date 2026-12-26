"""Read-only independent synthetic case evaluation and portfolio purple exercises."""

import json
import os
from pathlib import Path
from typing import Annotated, Literal

import typer
from hecate_agent.core.atomic_write import atomic_write_text
from rich.console import Console
from rich.table import Table

from hecate_runner.continuous_replay import evaluate_hunt_replay
from hecate_runner.purple_exercise import (
    BUCKET_SPECS,
    ORDERED_BUCKET_KEYS,
    build_gap_navigator_layer,
    render_purple_exercise_markdown,
    run_purple_exercise,
)


def replay_check(
    hunt_id: Annotated[str, typer.Argument(help="Hunt ID to evaluate")],
    workspace: Annotated[Path, typer.Option(help="Selected private workspace")] = Path("."),
    holdout_sha256: Annotated[
        str | None,
        typer.Option(
            "--holdout-sha256",
            help="Opt in to scoring the pinned private .hecate/replay_holdouts/H-XXXX.json file.",
        ),
    ] = None,
) -> None:
    """Evaluate reviewed synthetic cases offline; never tune, notify or execute."""
    try:
        report = evaluate_hunt_replay(workspace, hunt_id, holdout_sha256=holdout_sha256)
    except (ValueError, OSError) as exc:
        Console().print_json(data={"ok": False, "error": str(exc)})
        raise typer.Exit(1) from None
    Console().print_json(data=report)
    if (
        not report.get("ok")
        or report.get("failed_rules")
        or report.get("error_rules")
        or report.get("holdout_rules_failed")
        or report.get("holdout_rules_unsupported")
    ):
        raise typer.Exit(1)
    if report.get("not_assessed_rules"):
        raise typer.Exit(2)


def purple_exercise_cmd(
    workspace: Annotated[
        Path | None,
        typer.Option("--workspace", "-w", help="Private Hecate workspace path (default: config)."),
    ] = None,
    hunt: Annotated[
        list[str] | None,
        typer.Option("--hunt", help="Filter to specific hunt ID(s), e.g. --hunt H-0030."),
    ] = None,
    include_retired: Annotated[
        bool,
        typer.Option("--include-retired", help="Include retired/decommissioned hunts."),
    ] = False,
    run_replay: Annotated[
        bool,
        typer.Option("--run-replay", help="Evaluate offline replay fixtures when uncached."),
    ] = False,
    output_json: Annotated[
        Path | None,
        typer.Option("--output-json", help="Write structured purple exercise report JSON."),
    ] = None,
    output_markdown: Annotated[
        Path | None,
        typer.Option("--output-markdown", help="Write actionable Markdown gap report."),
    ] = None,
    output_layer: Annotated[
        Path | None,
        typer.Option("--output-layer", help="Write ATT&CK Navigator JSON gap layer."),
    ] = None,
    notify: Annotated[
        bool,
        typer.Option("--notify", help="Send purple exercise summary card to Slack."),
    ] = False,
    fail_on_gap: Annotated[
        bool,
        typer.Option("--fail-on-gap", help="Exit with code 1 if any actionable gap exists."),
    ] = False,
    output_format: Annotated[
        Literal["table", "markdown", "json"],
        typer.Option("--format", "-f", help="Console output format: table, markdown, or json."),
    ] = "table",
    github_step_summary: Annotated[
        bool,
        typer.Option(
            "--github-step-summary",
            help="Append Markdown gap summary to GITHUB_STEP_SUMMARY if set.",
        ),
    ] = False,
) -> None:
    """Run a portfolio-wide purple team exercise assessment and ATT&CK gap diagnosis."""
    from hecate_runner.config import Settings

    console = Console()
    settings = Settings()
    ws = Path(workspace) if workspace else settings.hecate_workspace
    if not ws.exists() or not ws.is_dir():
        console.print(f"[red]Workspace directory not found:[/red] {ws}")
        raise typer.Exit(1)

    hunt_filters: list[str] | None = None
    if hunt:
        hunt_filters = [item.strip() for raw in hunt for item in raw.split(",") if item.strip()]

    try:
        report = run_purple_exercise(
            ws,
            hunt_ids=hunt_filters,
            include_retired=include_retired,
            run_replay=run_replay,
            allowed_techniques=settings.bas_auto_techniques or None,
        )
    except ValueError as exc:
        console.print(f"[red]Invalid purple-exercise input:[/red] {exc}")
        raise typer.Exit(1) from None

    markdown_text: str | None = None
    if output_markdown or github_step_summary or output_format == "markdown":
        markdown_text = render_purple_exercise_markdown(report)

    if output_json:
        output_json.parent.mkdir(parents=True, exist_ok=True)
        atomic_write_text(output_json, json.dumps(report, indent=2), mode=0o644)
    if output_markdown and markdown_text is not None:
        output_markdown.parent.mkdir(parents=True, exist_ok=True)
        atomic_write_text(output_markdown, markdown_text, mode=0o644)
    if output_layer:
        output_layer.parent.mkdir(parents=True, exist_ok=True)
        layer = build_gap_navigator_layer(report)
        atomic_write_text(output_layer, json.dumps(layer, indent=2), mode=0o644)
    if github_step_summary and markdown_text is not None:
        summary_file = os.environ.get("GITHUB_STEP_SUMMARY", "").strip()
        if summary_file:
            with Path(summary_file).open("a", encoding="utf-8") as fh:
                fh.write(markdown_text + "\n")

    summary = report["summary"]
    if output_format == "json":
        typer.echo(json.dumps(report, indent=2))
    elif output_format == "markdown" and markdown_text is not None:
        typer.echo(markdown_text)
    else:
        cov = summary["coverage_metrics"]
        table = Table(title=f"Purple Team Portfolio Assessment ({summary['total_hunts']} hunts)")
        table.add_column("Bucket", style="bold")
        table.add_column("Hunts", justify="right")
        table.add_column("Rules", justify="right")
        for key in ORDERED_BUCKET_KEYS:
            spec = BUCKET_SPECS[key]
            table.add_row(
                spec.label,
                str(summary["bucket_counts"][key]),
                str(summary["rule_bucket_counts"][key]),
            )
        console.print(table)
        console.print(
            f"Live SIEM alert verified: {cov['live_alert_verified_pct']}% | "
            f"Live BAS verified: {cov['live_bas_verified_pct']}% | "
            f"Synthetic/smoke only: {cov['synthetic_or_smoke_pct']}% | "
            f"ATT&CK techniques with gaps: {summary['techniques_with_gaps']}/{summary['techniques_total']}"
        )
        if perm_denied := summary.get("permission_denied_hunts", 0):
            console.print(
                f"[dim]Permission denied on {perm_denied} private hunt(s); run as service role for full coverage.[/dim]"
            )

    if notify:
        from hecate_runner.notifications import notify_purple_exercise

        ok, msg = notify_purple_exercise(settings, report)
        console.print(f"[dim]Slack notification: {'sent' if ok else msg}[/dim]")

    if fail_on_gap and summary["has_actionable_gaps"]:
        raise typer.Exit(1)


def replay_challenge(
    hunt_id: Annotated[str, typer.Argument(help="Hunt ID to evaluate")],
    cases: Annotated[Path, typer.Option(help="Private challenge directory")],
    workspace: Annotated[Path, typer.Option(help="Catalog checkout")] = Path("."),
    withheld_sha256: Annotated[
        str | None,
        typer.Option(
            help="Opt in to frozen withheld scoring using its previously recorded SHA-256"
        ),
    ] = None,
) -> None:
    """Check independent Sigma cases offline without changing rules or review state."""
    from hecate_runner.replay_challenge import ChallengeError, evaluate_challenge

    try:
        report = evaluate_challenge(workspace, hunt_id, cases, withheld_sha256)
    except Exception as exc:
        # Parse errors may contain case text. Never send raw errors to logs.
        message = (
            str(exc) if isinstance(exc, ChallengeError) else "Unreadable or invalid challenge input"
        )
        typer.echo(json.dumps({"assessed": False, "error": message}))
        raise typer.Exit(2) from None
    typer.echo(json.dumps(report))
    if not report["passed"]:
        raise typer.Exit(1)
