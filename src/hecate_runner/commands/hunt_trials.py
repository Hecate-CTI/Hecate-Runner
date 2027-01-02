"""Test report hunts: write test events for them, run both in the lab, and repair a failure once."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Annotated, Any

import typer
from hecate_agent.core import data_rules
from hecate_agent.core.field_inventory import FieldInventory
from hecate_agent.core.report_events import write_events
from hecate_agent.core.report_hunts import repair_hunts, used_fields
from hecate_agent.core.report_sigma import write_sigma

from hecate_runner.commands.report_hunts import (
    _INVENTORY,
    _PUBLIC_BY,
    _count,
    _load_inventory,
    _provider,
    _ready,
    _report,
    _stop,
)
from hecate_runner.generated_queries import RECORD
from hecate_runner.report_drafts import (
    QUERY_FILE,
    SIGMA_FILE,
    format_cost,
    has_inventory,
    inventory_metadata,
    inventory_mismatch,
    save_hunts,
    save_lab_result,
    saved_hunt,
)
from hecate_runner.report_lab import Lab, LabResult, lab
from hecate_runner.slack_bot import review_hunt
from hecate_runner.workspace_paths import normalize_hunt_id

# Each hunt needs up to about 2,000 tokens of events, so a larger batch could be cut off.
BATCH = 8
SIGMA_BATCH = 16
MISSED = "missed its test events"


def _chosen(workspace: Path, digest: str, hunt_ids: list[str] | None) -> dict[str, Any]:
    """The hunts to test, by ID: every one from this report that awaits review, or the named ones."""
    names = hunt_ids or [
        path.parent.name for path in sorted((workspace / "queries").glob(f"H-*/{RECORD}"))
    ]
    chosen = {}
    for name in names:
        try:
            hunt_id = normalize_hunt_id(name)
            saved, hunt = saved_hunt(workspace, hunt_id)
            if saved.get("report_sha256") != digest:
                raise ValueError("it was written from another report")
        except ValueError as exc:
            if hunt_ids:
                raise _stop(f"{name} cannot be tested: {exc}") from exc
            continue
        chosen[hunt_id] = {"saved": saved, "hunt": hunt}
    if not chosen:
        raise _stop("No hunt from this report is awaiting review")
    return chosen


def _write_all(report: str, hunts: list[dict[str, str]], provider: Any) -> list[dict[str, Any]]:
    """Test events for every hunt. A failed call costs its hunts their events, not their lab run."""
    written: list[dict[str, Any]] = []
    for start in range(0, len(hunts), BATCH):
        batch = hunts[start : start + BATCH]
        try:
            written += write_events(report, batch, provider)
        except Exception as exc:
            typer.echo(
                f"No test events for {_count(len(batch), 'hunt')}: {type(exc).__name__}: {exc}"
            )
            written += [{"problems": [f"the call failed ({type(exc).__name__})"]} for _ in batch]
    return written


def _try(running: Lab, query: str, scenario: dict[str, Any]) -> LabResult:
    return running.run(query) if scenario["problems"] else running.test(query, scenario)


def _reason(result: LabResult) -> str:
    return result.error or (MISSED if result.missed else "")


def _for_repair(
    hunt: dict[str, str], scenario: dict[str, Any], result: LabResult
) -> dict[str, Any]:
    if result.error:
        problem = f"Elasticsearch refused the query: {result.error}"
    else:
        # Only the real activity is shown. Showing the harmless events would invite a query fitted to them.
        events = json.dumps(scenario["match"], ensure_ascii=False)
        problem = (
            "In a lab test the query did not match these events, which were written from the report "
            f"without seeing the query, as what the behaviour leaves behind: {events} "
            "If the query is right and the events are wrong, return the query unchanged."
        )
    return hunt | {"problems": [problem]}


def _sigma(
    running: Lab, tested: dict[str, tuple[dict[str, str], dict[str, Any], LabResult]], provider: Any
) -> dict[str, dict[str, Any]]:
    """A Sigma version of each hunt, kept only if the lab gets the same results from both.

    It is an extra: whatever goes wrong here is a reason, and never costs a hunt its lab result.
    """
    found: dict[str, dict[str, Any]] = {}
    ids = list(tested)
    for start in range(0, len(ids), SIGMA_BATCH):
        batch = ids[start : start + SIGMA_BATCH]
        try:
            answers = write_sigma([tested[i][0] for i in batch], provider)
        except Exception as exc:
            answers = [{"problem": f"the call failed ({type(exc).__name__})"} for _ in batch]
        found |= dict(zip(batch, answers, strict=True))
    for i, sigma in found.items():
        if sigma["problem"]:
            continue
        _, scenario, result = tested[i]
        try:
            if running.test(sigma["queries"]["elastic_eql"], scenario) != result:
                sigma["problem"] = "in the lab it behaves differently from the hunt"
        except RuntimeError:
            sigma["problem"] = "the lab did not finish it"
    return found


def _keep(
    workspace: Path,
    hunt_id: str,
    query: str,
    scenario: dict[str, Any],
    result: LabResult,
    sigma: dict[str, Any] | None,
    *,
    inventory: FieldInventory | None = None,
) -> None:
    untested = scenario["problems"]
    save_lab_result(
        workspace,
        hunt_id,
        query,
        _reason(result),
        events=f"no test events: {untested[0]}" if untested else "tested",
        also_matches=result.also_matches,
        scenario=None if untested else scenario,
        inventory=inventory,
        sigma=sigma,
    )


def test_hunts_command(
    report: Path,
    hunt_ids: Annotated[
        list[str] | None,
        typer.Argument(
            help="Hunts to test. Without any, every hunt from this report awaiting review."
        ),
    ] = None,
    public_by: str = _PUBLIC_BY,
    inventory: Path | None = _INVENTORY,
    sigma: Annotated[
        bool, typer.Option(help="Also save a Sigma version of each hunt that finds its events.")
    ] = True,
) -> None:
    """Test hunts on events a model writes from the report without seeing the queries.

    A hunt that Elastic refuses, or that misses its events, is repaired once.
    """
    workspace = _ready(public_by)
    text, digest = _report(report)
    loaded_inventory = _load_inventory(inventory)
    chosen = _chosen(workspace, digest, hunt_ids)
    for hunt_id, item in chosen.items():
        saved = item["saved"]
        if not has_inventory(saved):
            continue
        if loaded_inventory is None:
            raise _stop(
                f"{hunt_id} used a field inventory; supply --inventory to test or repair it without dropping inventory checks"
            )
        if problem := inventory_mismatch(saved, loaded_inventory):
            raise _stop(f"{hunt_id} cannot be tested: {problem}")
    ids = list(chosen)
    hunts = [chosen[hunt_id]["hunt"] for hunt_id in ids]
    repaired: dict[str, tuple[dict[str, Any], LabResult]] = {}
    repair_problems: dict[str, list[str]] = {}
    finished, stopped = False, ""
    try:
        # The lab starts before any model call: if it cannot start, nothing has been paid for.
        lab_ctx = lab() if loaded_inventory is None else lab(inventory=loaded_inventory)
        with data_rules.job(data_rules.PUBLIC) as job, lab_ctx as running:
            provider = _provider()
            scenarios = dict(zip(ids, _write_all(text, hunts, provider), strict=True))
            results = {i: _try(running, chosen[i]["hunt"]["query"], scenarios[i]) for i in ids}
            faulty = [i for i in ids if _reason(results[i])]
            if faulty:
                back = [_for_repair(chosen[i]["hunt"], scenarios[i], results[i]) for i in faulty]
                try:
                    answers = repair_hunts(text, back, provider)
                except data_rules.DataRuleError as exc:
                    typer.echo(f"No repair: {exc}")
                    answers = []
                for i, hunt in zip(faulty, answers, strict=False):
                    if loaded_inventory is not None:
                        missing = sorted(
                            used_fields(hunt["query"]) - loaded_inventory.queryable_fields()
                        )
                        if missing:
                            hunt = hunt | {
                                "problems": [
                                    *hunt["problems"],
                                    f"your field inventory has no {', '.join(missing)}",
                                ]
                            }
                    changed = hunt["query"] != chosen[i]["hunt"]["query"]
                    if changed and not hunt["problems"]:
                        repaired[i] = (hunt, _try(running, hunt["query"], scenarios[i]))
                    elif changed and hunt["problems"]:
                        repair_problems[i] = list(hunt["problems"])
            versions: dict[str, dict[str, Any]] = {}
            if sigma:
                tested = {}
                for i in ids:
                    hunt, result = repaired.get(i, (chosen[i]["hunt"], results[i]))
                    if not _reason(result) and not scenarios[i]["problems"]:
                        tested[i] = (hunt, scenarios[i], result)
                versions = _sigma(running, tested, provider)
            finished = True
    except (RuntimeError, ValueError) as exc:
        # Reaching the cost cap stops the job, but what the lab had finished is still true.
        if finished and isinstance(exc, data_rules.CostCapError):
            stopped = str(exc)
        else:
            raise _stop(f"Nothing was recorded: {type(exc).__name__}: {exc}", 1) from exc

    failed = 0
    for i in ids:
        earlier = chosen[i]["saved"]["queries"][QUERY_FILE].get("lab_run") or {}
        if scenarios[i]["problems"] and not results[i].error and earlier.get("events") == "tested":
            typer.echo(f"{i}: no new test events, so its earlier result stays")
            continue
        try:
            # A version made for the repaired query belongs to the new hunt, not to this one.
            version = None if _reason(results[i]) else versions.get(i)
            _keep(
                workspace,
                i,
                chosen[i]["hunt"]["query"] + "\n",
                scenarios[i],
                results[i],
                version,
                inventory=loaded_inventory,
            )
        except ValueError as exc:
            failed += 1
            typer.echo(f"{i}: not recorded, because {exc}")
            continue
        reason = _reason(results[i])
        if reason and i in repaired and not _reason(repaired[i][1]):
            hunt, result = repaired[i]
            saved = chosen[i]["saved"]
            note = f"Lab: {reason}"
            kept = {key: saved[key] for key in ("report_sha256", "prompt_sha256", "model")}
            if loaded_inventory is not None:
                kept |= inventory_metadata(loaded_inventory)
            found = kept | {"hunts": [hunt], "rewrites": i, "note": note}
            (new,), _ = save_hunts(
                workspace, found, job.summary(), summarize=False, inventory=loaded_inventory
            )
            _keep(
                workspace,
                new,
                hunt["query"] + "\n",
                scenarios[i],
                result,
                versions.get(i),
                inventory=loaded_inventory,
            )
            done = review_hunt(
                workspace,
                i,
                approve=False,
                reviewer=public_by,
                reason=f"Rewritten as {new}. {note}",
            )
            ending = "" if done["ok"] else f" ({i} could not be closed: {done['error']})"
            typer.echo(f"{new} replaces {i}: {reason}{ending}")
            reason, results[new], i = "", result, new
        if reason:
            failed += 1
            if i in repair_problems:
                again = f", and its repair failed: {'; '.join(repair_problems[i])}"
            elif i in repaired:
                again = ", and its repair failed too"
            else:
                again = ""
            typer.echo(f"{i}: {reason}{again}")
        elif matches := results[i].also_matches:
            typer.echo(f"{i}: finds its events, but also matches {'; '.join(matches)}")
    untested = sum(bool(scenario["problems"]) for scenario in scenarios.values())
    typer.echo(
        f"{_count(len(ids), 'hunt')} tested, {failed} failed, {untested} without test events, "
        f"{format_cost(job.summary()['cost_usd'])}. The events are made up, so also try each hunt on real data."
    )
    if sigma:
        saved_as = sum(not version["problem"] for version in versions.values())
        typer.echo(
            f"{saved_as} of {_count(len(ids), 'hunt')} also in Sigma. See {SIGMA_FILE} beside the "
            "query. Its queries for other targets have not been run."
        )
    if stopped:
        typer.echo(f"Stopped early: {stopped}")
    if failed or stopped:
        raise typer.Exit(1)
