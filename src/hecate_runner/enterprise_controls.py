"""Independent fixtures and evidence comparisons for enterprise pack generation."""

from __future__ import annotations

import json
import runpy
from collections import Counter
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import yaml
from hecate_agent.agents.llm.sigma.enterprise import EnterpriseRule, ecs_field
from hecate_agent.core.sigma_evaluator import SigmaEvaluator

from hecate_runner.draft_quality import rule_problem

DATA = Path(__file__).parent / "pack_data"
COUNTS = {"WIN": 84, "AD": 85, "M365": 96, "RANS": 290}


def corpus_key(rule: EnterpriseRule) -> str:
    return rule.code if rule.values or rule.code.startswith("GEN-") else rule.profile.split("-")[0]


def corpus(rule: EnterpriseRule) -> dict[str, Any]:
    family = rule.profile.split("-")[0]
    data = json.loads((DATA / (family.lower() + "-controls.json")).read_bytes())
    if len(data["rows"]) != COUNTS[family]:
        raise ValueError("Incomplete synthetic corpus")
    if not rule.values:
        return dict(data)
    # Build one positive and mutate one invariant at a time. These examples are
    # deliberately independent of the rendered query and its escaping.
    scope = "organization.id" if family == "M365" else "host.id"
    common = {scope: "lab-a", "@timestamp": "2026-01-01T00:00:00Z"}
    value = rule.values[0]
    if family == "WIN":
        parent = "C:\\Tools\\" + value
        child = "C:\\Tools\\" + rule.values[1]
        common.update(
            {
                "host.os.type": "windows",
                "event.type": "start",
                "event.category": "process",
                "process.parent.executable": parent,
                "process.executable": child,
            }
        )
        variants = {
            "process.parent.executable": parent + ".bak",
            "process.executable": child + ".old",
            "event.type": "end",
            "event.category": "file",
            "host.os.type": "linux",
        }
    elif family == "AD":
        sid = "S-1-5-21-400-500-600-" + value
        common.update(
            {
                "host.os.type": "windows",
                "winlog.provider_name": "Microsoft-Windows-Security-Auditing",
                "winlog.channel": "Security",
                "event.code": "4728",
                "winlog.event_data.TargetSid": sid,
            }
        )
        variants = {
            "winlog.event_data.TargetSid": sid + "1",
            "event.code": "4729",
            "winlog.channel": "Application",
            "host.os.type": "linux",
            "winlog.provider_name": "Other",
        }
    elif family == "M365":
        common.update(
            {
                "event.outcome": "success",
                "event.dataset": "m365.directory",
                "m365.category": "ApplicationManagement",
                "m365.resource_app_id": "00000003-0000-0000-c000-000000000000",
                "m365.permission": value,
                "event.action": "Add app role assignment to service principal",
                "m365.grant_type": "application",
            }
        )
        variants = {
            "m365.permission": value + ".Other",
            "event.outcome": "failure",
            "m365.resource_app_id": "other",
            "m365.grant_type": "delegated",
            "event.action": "Remove app role assignment",
        }
    else:
        target = "HKLM\\SYSTEM\\CurrentControlSet\\Services\\" + value + "\\Start"
        common.update(
            {
                "host.os.type": "windows",
                "event.code": "13",
                "winlog.provider_name": "Microsoft-Windows-Sysmon",
                "winlog.channel": "Microsoft-Windows-Sysmon/Operational",
                "winlog.event_data.TargetObject": target,
                "winlog.event_data.Details": "DWORD (0x00000004)",
            }
        )
        variants = {
            "winlog.event_data.TargetObject": target + ".old",
            "winlog.event_data.Details": "DWORD (0x00000002)",
            "event.code": "12",
            "host.os.type": "linux",
            "winlog.channel": "Security",
        }
    variants[scope] = "outside"
    rows = (
        [common]
        + [{**common, k: v} for k, v in variants.items()]
        + [{**common, k: None} for k in variants]
    )
    return {
        "scope": {scope: ["lab-a"]},
        "rows": rows,
        "expected": {rule.code: {"selected": [["0"]]}},
    }


def composed_controls(candidate: dict[str, Any]) -> dict[str, Any]:
    """Mutate the verified selection before inspecting any rendered query."""
    terms = candidate["terms"]
    scope = candidate["scope_field"]
    rows: list[dict[str, Any]] = []
    labels: list[str] = []
    epoch = datetime(2026, 1, 1, tzinfo=UTC)

    def add(label: str, term: dict[str, str], ms: int, **changes: Any) -> None:
        labels.append(label)
        rows.append(
            {
                "@timestamp": (epoch + timedelta(milliseconds=ms)).isoformat(),
                "event.category": "test",
                scope: "lab-a",
                **term,
                **changes,
            }
        )

    if len(terms) == 1:
        add("positive", terms[0], 0)
        for key in [*terms[0], scope]:
            add("different " + key, terms[0], 0, **{key: "other-" + terms[0].get(key, "lab-a")})
            add("missing " + key, terms[0], 0, **{key: None})
        expected = [["0"]]
    else:
        first, second = terms
        _, actor = candidate["join_fields"]
        span = candidate["maxspan_seconds"] * 1000

        def pair(
            label: str, delay: int, changes: dict[str, str] | None = None, *, reverse: bool = False
        ) -> None:
            left, right = (second, first) if reverse else (first, second)
            add(label + " start", left, 0, **{actor: label})
            add(label + " end", right, delay, **{actor: label, **(changes or {})})

        pair("positive", span - 1)
        pair("late", span + 1)
        pair("different actor", 1, {actor: "unrelated"})
        pair("outside", 1, {scope: "other"})
        if first != second:
            pair("reverse", 1, reverse=True)
        for key in second:
            pair("different " + key, 1, {key: "other-" + second[key]})
        for key in first:
            add("different first " + key, first, 0, **{actor: key, key: "other-" + first[key]})
            add("unchanged second " + key, second, 1, **{actor: key})
        for missing in ("", None):
            # Keep the two empty-key examples outside each other's window.
            start = 2 * span if missing is None else 4 * span
            add("missing actor start", first, start, **{actor: missing})
            add("missing actor end", second, start + 1, **{actor: missing})
        expected = [["0", "1"]]
    return {
        "scope": {scope: ["lab-a"]},
        "rows": rows,
        "labels": labels,
        "expected": {candidate["id"]: {"selected": expected}},
    }


def check_sigma(rule: EnterpriseRule, data: dict[str, Any], *, mapped: bool = False) -> None:
    if not rule.sigma:
        return
    doc = yaml.safe_load(rule.sigma)
    # Core converted it with the fields its profile declares.
    issue = rule_problem(doc, rule.code + ".yml", check_translation=False)
    if issue:
        raise ValueError(f"{rule.code}: {issue}")
    evaluator = SigmaEvaluator(rule.sigma)
    fields = {
        k.partition("|")[0]
        for name, terms in doc["detection"].items()
        if name != "condition"
        for k in terms
    }
    matches = []
    for i, row in enumerate(data["rows"]):
        if any(row.get(k) not in values for k, values in data["scope"].items()):
            continue
        if doc["logsource"].get("product") == "windows" and row.get("host.os.type") != "windows":
            continue
        if doc["logsource"].get("category") == "process_creation" and (
            row.get("event.category") != "process" or row.get("event.type") != "start"
        ):
            continue
        event = (
            row if mapped else {key: row[ecs_field(key)] for key in fields if ecs_field(key) in row}
        )
        if evaluator.matches(event):
            matches.append([str(i)])
    if (
        evaluator.errors
        or not matches
        or sorted(matches) != sorted(data["expected"][rule.code]["selected"])
    ):
        raise ValueError(f"Sigma evidence mismatch for {rule.code}")


def compare(rule: EnterpriseRule, response: dict[str, Any], expected: dict[str, Any]) -> None:
    seq = rule.eql.startswith("sequence ")
    hits = response.get("hits", {})
    want = expected["selected"]
    if (
        not want
        or response.get("is_partial") is not False
        or response.get("is_running") is not False
        or any(response.get(k) for k in ("timed_out", "shard_failures", "error"))
        or hits.get("total") != {"value": len(want), "relation": "eq"}
    ):
        raise ValueError(f"Elastic incomplete or count mismatch for {rule.code}")
    actual = (
        [[e["_id"] for e in pair["events"]] for pair in hits["sequences"]]
        if seq
        else [[e["_id"]] for e in hits["events"]]
    )
    if sorted(want) != sorted(actual):
        raise ValueError(f"Elastic event identity mismatch for {rule.code}")
    if rule.code.startswith("RANS-"):
        # Run the same trusted offline grouping logic that ships in the pilot.
        module = DATA / "correlation.py"
        if not module.exists():
            module = DATA.parents[2] / "deploy/hunt-pilot/correlation.py"
        review = runpy.run_path(str(module))["review"]
        findings = review(int(rule.code[-1]), response)
        groups = [[x[1] for x in item["evidence"]] for item in findings]
        if not groups or Counter(map(tuple, groups)) != Counter(map(tuple, expected["findings"])):
            raise ValueError(f"Final finding evidence mismatch for {rule.code}")
