"""CLI command for resident perpetual daemon worker loop."""

from __future__ import annotations

import contextlib
import logging
import signal
import sys
import threading
import time
from pathlib import Path
from typing import Annotated, Any, cast

import typer
from rich import box
from rich.console import Console
from rich.panel import Panel

from hecate_runner.config import Settings
from hecate_runner.orchestrator import RunResult
from hecate_runner.state import seconds_until_next_utc_day as _seconds_until_next_utc_day
from hecate_runner.work_locks import acquire_work_lock

log = logging.getLogger(__name__)
console = Console()


def _get_settings() -> Settings:
    cli_mod = sys.modules.get("hecate_runner.cli")
    if cli_mod and hasattr(cli_mod, "Settings"):
        return cast(Settings, cli_mod.Settings())
    return Settings()


def _get_build_default_orchestrator() -> Any:
    cli_mod = sys.modules.get("hecate_runner.cli")
    if cli_mod and hasattr(cli_mod, "build_default_orchestrator"):
        return cli_mod.build_default_orchestrator
    from hecate_runner.orchestrator import build_default_orchestrator

    return build_default_orchestrator


def _get_configure_logging() -> Any:
    cli_mod = sys.modules.get("hecate_runner.cli")
    if cli_mod and hasattr(cli_mod, "_configure_logging"):
        return cli_mod._configure_logging
    from hecate_runner.cli import _configure_logging

    return _configure_logging


def _print_result(result: RunResult) -> None:
    console.print()
    console.print(f"[bold]Outcome:[/bold] {result.outcome}")
    if result.generation:
        console.print(result.generation.summary, markup=False)
    if result.review_path:
        console.print(f"Private review {result.review_path}", markup=False)
    if result.detail:
        console.print(f"[bold]Detail:[/bold] {result.detail}")
    if result.hunt_id:
        console.print(f"[bold]Hunt ID:[/bold] {result.hunt_id}")
    if result.research_id:
        console.print(f"[bold]Research ID:[/bold] {result.research_id}")
    if result.draft_path:
        console.print(f"[bold]Draft path:[/bold] {result.draft_path}")


_SWEEP_JOB_LOCK = threading.Lock()
_REPLAY_JOB_LOCK = threading.Lock()


def _execute_sweep_job(settings: Settings, console: Console | None = None) -> Any:
    """Execute scheduled hunt sweeps bounded by in-process and workspace locks."""
    if not _SWEEP_JOB_LOCK.acquire(blocking=False):
        log.debug("Scheduled sweep job already running in process; skipping tick.")
        return None
    try:
        workspace = Path(settings.hecate_workspace)
        lock_path = workspace / ".hecate" / "sweeps.lock"
        file_lock = acquire_work_lock(lock_path)
        if file_lock is None:
            log.debug("Another worker is executing hunt sweeps; skipping tick.")
            return None
        try:
            log.info("Daemon executing scheduled hunt sweep check...")
            from hecate_runner.execution.scheduler import HuntExecutionScheduler

            sched = HuntExecutionScheduler(settings=settings)
            sweep_res = sched.run_scheduled_sweeps()
            if sweep_res and console is not None:
                console.print(
                    f"[bold cyan]🎯 Daemon processed {len(sweep_res)} hunt sweeps.[/bold cyan]"
                )
            return sweep_res
        except Exception as sweep_err:
            log.error("Daemon hunt sweep error: %s", sweep_err, exc_info=True)
            return None
        finally:
            with contextlib.suppress(Exception):
                file_lock.close()
    finally:
        _SWEEP_JOB_LOCK.release()


def _execute_replay_job(settings: Settings, console: Console | None = None) -> Any:
    """Execute continuous Purple Team replay bounded by in-process and workspace locks."""
    if not _REPLAY_JOB_LOCK.acquire(blocking=False):
        log.debug("Continuous replay job already running in process; skipping tick.")
        return None
    try:
        workspace = Path(settings.hecate_workspace)
        lock_path = workspace / ".hecate" / "replay.lock"
        file_lock = acquire_work_lock(lock_path)
        if file_lock is None:
            log.debug("Another worker is executing continuous replay; skipping tick.")
            return None
        try:
            log.info(
                "Daemon executing continuous Purple Team replay verification across active hunts..."
            )
            from hecate_runner.purple_team import run_continuous_replay_sweep

            sweep_outcomes = run_continuous_replay_sweep(settings)
            if sweep_outcomes and console is not None:
                failed = sum(
                    1
                    for o in sweep_outcomes
                    if o.get("failed_rules", 0) > 0 or o.get("error_rules", 0) > 0
                )
                not_assessed = sum(
                    1
                    for o in sweep_outcomes
                    if o.get("failed_rules", 0) == 0
                    and o.get("error_rules", 0) == 0
                    and o.get("not_assessed_rules", 0) > 0
                )
                console.print(
                    f"[bold magenta]🛡️ Daemon completed continuous replay across "
                    f"{len(sweep_outcomes)} hunts ({failed} with failures/errors, "
                    f"{not_assessed} not assessed).[/bold magenta]"
                )
            return sweep_outcomes
        except Exception as pt_err:
            log.error("Daemon Purple Team continuous replay error: %s", pt_err, exc_info=True)
            return None
        finally:
            with contextlib.suppress(Exception):
                file_lock.close()
    finally:
        _REPLAY_JOB_LOCK.release()


def _llm_error_backoff_sec(effective_interval: int, consecutive_errors: int) -> int:
    """Exponentially back off repeated LLM errors: 900s -> 1800s -> 3600s (capped)."""
    exponent = max(0, consecutive_errors - 1)
    backoff = int(min(900 * (1 << min(exponent, 2)), 3600))
    return max(effective_interval, backoff)


def daemon(
    interval: Annotated[
        int | None,
        typer.Option(
            "--interval",
            "-i",
            help="Polling interval in seconds when intake queue is empty (default from settings: 60s).",
        ),
    ] = None,
    max_cycles: Annotated[
        int | None,
        typer.Option(
            "--max-cycles",
            "-m",
            help="Maximum number of cycles to run before exiting (default: infinite).",
        ),
    ] = None,
    dry_run: Annotated[
        bool,
        typer.Option("--dry-run", help="Show what would happen without calling hecate."),
    ] = False,
    force: Annotated[
        bool,
        typer.Option(
            "--force",
            "--ignore-quota",
            help="Bypass daily draft, research quota, and spacing limits.",
        ),
    ] = False,
    sweeps: Annotated[
        bool,
        typer.Option(
            "--sweeps/--no-sweeps",
            help="Enable periodic auto-hunt sweep execution in the daemon loop (default: True).",
        ),
    ] = True,
) -> None:
    """Run orchestrator perpetually as a resident daemon with an event-driven worker loop."""
    settings = _get_settings()
    configure_logging = _get_configure_logging()
    configure_logging(settings)
    build_default_orch = _get_build_default_orchestrator()

    raw_interval = interval if interval is not None else settings.daemon_interval_sec
    if raw_interval is None or int(raw_interval) < 0:
        console.print(f"[bold red]Invalid --interval:[/bold red] {raw_interval!r} (must be >= 0).")
        raise typer.Exit(code=1)
    effective_interval = int(raw_interval)
    if max_cycles is not None and max_cycles < 0:
        console.print(f"[bold red]Invalid --max-cycles:[/bold red] {max_cycles!r} (must be >= 0).")
        raise typer.Exit(code=1)
    stop_event = threading.Event()
    sweep_wake = threading.Semaphore(0)
    replay_wake = threading.Semaphore(0)
    sweep_interval_sec = float(settings.auto_hunt_sweep_interval_sec)
    replay_interval_sec = float(settings.purple_team_continuous_replay_interval_sec)

    def _request_stop() -> None:
        stop_event.set()
        sweep_wake.release()
        replay_wake.release()

    def _sig_handler(signum: int, frame: Any) -> None:
        signame = signal.Signals(signum).name
        console.print(
            f"\n[bold yellow]Daemon received {signame}. Initiating graceful shutdown...[/bold yellow]"
        )
        _request_stop()

    signal.signal(signal.SIGINT, _sig_handler)
    signal.signal(signal.SIGTERM, _sig_handler)

    max_cycles_display = "unlimited" if max_cycles is None else str(max_cycles)
    console.print(
        Panel(
            f"[bold green]Starting Hecate-Runner Autonomous Daemon[/bold green]\n\n"
            f"• Workspace: [cyan]{settings.hecate_workspace}[/cyan]\n"
            f"• CTI Provider: [cyan]{settings.cti_provider}[/cyan]\n"
            f"• Idle Poll Interval: [cyan]{effective_interval}s[/cyan]\n"
            f"• Auto Hunt Sweeps: [cyan]{'enabled (' + str(settings.auto_hunt_sweep_interval_sec) + 's interval)' if (sweeps and settings.auto_hunt_execution_enabled) else 'disabled'}[/cyan]\n"
            f"• Continuous Purple Team: [cyan]{'enabled (' + str(settings.purple_team_continuous_replay_interval_sec) + 's interval)' if settings.purple_team_continuous_replay_interval_sec > 0 else 'disabled'}[/cyan]\n"
            f"• Max Cycles: [cyan]{max_cycles_display}[/cyan]\n"
            f"• Research Reuse: [cyan]{'enabled (<=' + str(settings.research_reuse_max_age_days) + 'd)' if settings.research_reuse_enabled else 'disabled'}[/cyan]\n"
            f"• Dry Run: [cyan]{dry_run}[/cyan]\n"
            f"• Force Quotas: [cyan]{force}[/cyan]\n\n"
            "[dim]Press Ctrl+C to terminate cleanly.[/dim]",
            title="⚡ Hecate Daemon",
            box=box.ROUNDED,
        )
    )

    from hecate_runner.integration_checks import start_health_refresh

    cycles_completed = 0
    consecutive_llm_errors = 0
    if max_cycles is not None and max_cycles == 0:
        console.print("[bold green]Reached max cycles (0). Exiting daemon.[/bold green]")
        console.print("[bold green]Hecate daemon shut down gracefully after 0 cycles.[/bold green]")
        raise typer.Exit(code=0)

    retained_cti = None
    try:
        from hecate_runner.cti import get_provider

        retained_cti = get_provider(settings.cti_provider, settings=settings)
    except Exception as exc:
        log.warning(
            "Could not pre-initialize retained CTI provider (%s); orchestrator will construct per cycle",
            exc,
        )

    worker_threads: list[threading.Thread] = []

    if sweeps and settings.auto_hunt_execution_enabled and not dry_run:
        sweep_ready = threading.Event()

        def _sweep_worker_runner() -> None:
            try:
                _execute_sweep_job(settings, console)
            finally:
                sweep_ready.set()
            while not stop_event.is_set():
                sweep_wake.acquire(timeout=sweep_interval_sec)
                if not stop_event.is_set():
                    _execute_sweep_job(settings, console)

        t_sweep = threading.Thread(
            target=_sweep_worker_runner,
            name="hecate-daemon-sweep-worker",
            daemon=True,
        )
        worker_threads.append(t_sweep)
        t_sweep.start()
        start_wait = time.time()
        while not sweep_ready.is_set() and (time.time() - start_wait) < 1.0:
            time.sleep(0.01)

    if replay_interval_sec > 0 and not dry_run:
        replay_ready = threading.Event()

        def _replay_worker_runner() -> None:
            try:
                _execute_replay_job(settings, console)
            finally:
                replay_ready.set()
            while not stop_event.is_set():
                replay_wake.acquire(timeout=replay_interval_sec)
                if not stop_event.is_set():
                    _execute_replay_job(settings, console)

        t_replay = threading.Thread(
            target=_replay_worker_runner,
            name="hecate-daemon-replay-worker",
            daemon=True,
        )
        worker_threads.append(t_replay)
        t_replay.start()
        start_wait = time.time()
        while not replay_ready.is_set() and (time.time() - start_wait) < 1.0:
            time.sleep(0.01)

    try:
        while not stop_event.is_set():
            start_health_refresh(settings)
            kwargs: dict[str, Any] = {}
            if force:
                kwargs["ignore_quota"] = True
            if retained_cti is not None:
                kwargs["cti_provider"] = retained_cti

            try:
                orch = build_default_orch(settings, **kwargs)
            except TypeError:
                kwargs.pop("cti_provider", None)
                orch = build_default_orch(settings, **kwargs)

            log.info("Daemon executing cycle #%d...", cycles_completed + 1)
            try:
                result = orch.run_once(dry_run=dry_run)
            finally:
                if retained_cti is None:
                    provider = getattr(orch, "cti", None)
                    if provider is not None:
                        provider.close()
            _print_result(result)
            cycles_completed += 1

            if max_cycles is not None and cycles_completed >= max_cycles:
                console.print(
                    f"[bold green]Reached max cycles ({max_cycles}). Exiting daemon.[/bold green]"
                )
                break

            if stop_event.is_set():
                break

            if result.outcome in ("llm_unhealthy", "llm_error", "hypothesis_fallback"):
                consecutive_llm_errors += 1
            else:
                consecutive_llm_errors = 0

            # If an item was successfully drafted, check if there is immediate pending work before sleeping
            if result.outcome in ("draft_created", "drafted"):
                log.info(
                    "Cycle completed with draft %s. Pausing 5s before next item...", result.hunt_id
                )
                stop_event.wait(5.0)
            elif result.outcome in ("empty", "queue_empty", "no_cti"):
                log.info("CTI intake queue is idle. Sleeping for %ds...", effective_interval)
                stop_event.wait(float(effective_interval))
            elif result.outcome in (
                "quota_reached",
                "quota_exceeded",
                "research_quota_reached",
            ):
                # Draft/research quotas reset at UTC midnight. Sleep until then
                # (interruptible) instead of waking every idle interval to no-op.
                wait_sec = _seconds_until_next_utc_day()
                log.warning(
                    "Daily quota reached (%s). Sleeping until next UTC day (~%ds)...",
                    result.detail or result.outcome,
                    int(wait_sec),
                )
                stop_event.wait(float(wait_sec))
            elif result.outcome == "sweep_quota_reached":
                # Only the indicator-sweep budget is exhausted; behavioral CTI
                # drafts may still proceed on the next poll interval.
                log.info(
                    "Daily indicator sweep quota reached (%s). Polling again in %ds...",
                    result.detail or result.outcome,
                    effective_interval,
                )
                stop_event.wait(float(effective_interval))
            elif result.outcome == "spacing_cooldown":
                # Do not thrash every 60s when cooldown has hours remaining.
                # Sleep until cooldown expires, polling at least every 15m (900s)
                # so newly arrived fast indicator sweeps are not starved,
                # and no less than effective_interval.
                rem_sec: float | None = getattr(result, "cooldown_remaining_sec", None)
                if rem_sec is None and result.detail and "/" in result.detail:
                    try:
                        elapsed_str, total_str = result.detail.replace("h", "").split("/")
                        rem = (float(total_str) - float(elapsed_str)) * 3600.0
                        if rem > 0:
                            rem_sec = rem
                    except Exception:
                        pass

                if rem_sec is not None and rem_sec > 0:
                    wait_sec = int(max(float(effective_interval), min(rem_sec, 900.0)))
                else:
                    wait_sec = effective_interval

                log.info(
                    "Spacing cooldown active (%s). Checking again in %ds...",
                    result.detail or "",
                    wait_sec,
                )
                stop_event.wait(float(wait_sec))
            elif result.outcome in ("llm_unhealthy", "llm_error", "hypothesis_fallback"):
                from hecate_runner.integration_checks import reset_llm_startup_probe

                wait_sec = _llm_error_backoff_sec(effective_interval, consecutive_llm_errors)
                log.warning(
                    "LLM provider unavailable/degraded (%s: %s; consecutive=%d). Backing off %ds before retrying...",
                    result.outcome,
                    result.detail or "check credentials/provider",
                    consecutive_llm_errors,
                    wait_sec,
                )
                stop_event.wait(float(wait_sec))
                reset_llm_startup_probe()
            else:
                log.info(
                    "Cycle completed with status '%s'. Sleeping for %ds...",
                    result.outcome,
                    effective_interval,
                )
                stop_event.wait(float(effective_interval))

    except Exception as exc:
        log.error("Fatal daemon error: %s", exc, exc_info=True)
        console.print(f"[bold red]Fatal daemon exception:[/bold red] {exc}")
        raise typer.Exit(code=1) from exc
    finally:
        _request_stop()
        for t in worker_threads:
            with contextlib.suppress(Exception):
                t.join(timeout=2.0)
        if retained_cti is not None:
            with contextlib.suppress(Exception):
                retained_cti.close()

    console.print(
        f"[bold green]Hecate daemon shut down gracefully after {cycles_completed} cycles.[/bold green]"
    )
    raise typer.Exit(code=0)


daemon_cmd = daemon
