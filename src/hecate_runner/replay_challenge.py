"""Read-only, pinned challenges for a frozen Sigma inventory. No tuning or generation."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any, NamedTuple

from hecate_agent.core.sigma_evaluator import SigmaEvaluator

from hecate_runner.rdp_replay import RdpRule, batch, login_group
from hecate_runner.replay_holdout import event_group
from hecate_runner.workspace_paths import (
    normalize_hunt_id,
    query_directory,
    read_artifact,
    workspace_path,
)

Record = dict[str, Any]
_SOURCE = frozenset({"product", "category", "platform", "os", "event_type", "class"})


class ChallengeError(ValueError):
    """Only fixed, payload-free messages may be shown to the operator."""


def _require(ok: bool, reason: str) -> None:
    if not ok:
        raise ChallengeError(reason)


def unique_json_keys(pairs: list[tuple[str, Any]]) -> Record:
    result: Record = {}
    for key, value in pairs:
        _require(key not in result, "Duplicate JSON key")
        result[key] = value
    return result


def _digest(raw: str) -> str:
    return hashlib.sha256(raw.encode()).hexdigest()


def _document(root: Path, folder: str, hunt: str, inventory: set[str]) -> tuple[Record, str]:
    raw = read_artifact(workspace_path(root, folder, f"{hunt}.json"), root)
    data = json.loads(raw, object_pairs_hook=unique_json_keys)
    _require(
        isinstance(data, dict)
        and type(data.get("schema")) is int
        and data["schema"] == 1
        and data.get("hunt_id") == hunt,
        "Incorrect case schema or hunt",
    )
    rules = data.get("rules")
    _require(
        isinstance(rules, dict)
        and set(rules) == inventory
        and all(isinstance(r, dict) for r in rules.values()),
        "Incomplete or unexpected rule inventory",
    )
    return data, _digest(raw)


def _group(event: Any) -> str:
    _require(
        isinstance(event, dict)
        and bool(event)
        and len({k.casefold() for k in event}) == len(event)
        and all(
            k.strip()
            and k.lower() not in _SOURCE
            and type(v) in (str, int, bool, float)
            and (not isinstance(v, str) or v.strip())
            for k, v in event.items()
        ),
        "Expected a nonempty flat event without source labels",
    )
    key = event_group(event)
    _require(key != event_group({}), "Empty behavior group")
    return key


def _score(raw: str, regression: Record, challenge: Record, withheld: Record | None) -> Record:
    digest = _digest(raw)
    _require(
        digest == challenge.get("rule_sha256") == regression.get("rule_sha256"),
        "Rule bytes changed since case preparation",
    )
    _require(
        all(
            isinstance(challenge.get(k), str) and challenge[k].strip()
            for k in ("source_reference", "rationale", "probe_field")
        ),
        "Missing case provenance or probe field",
    )
    evaluator = SigmaEvaluator(raw, strict_logsource=True)
    _require(
        not evaluator.errors and bool(evaluator.category) and not evaluator.service,
        "Invalid or unsupported rule source",
    )
    source = {"category": evaluator.category}
    if evaluator.product:
        source["product"] = evaluator.product

    def matches(event: Record, *, mismatch: bool = False) -> bool:
        result = evaluator.evaluate_event({**source, **event})
        _require(
            result.logsource_matched != mismatch
            and not any(s.startswith("Condition evaluation error") for s in result.reasons),
            "Log source or condition evaluation error",
        )
        return result.matched

    checks: dict[str, bool] = {}
    for name in ("positive", "benign", "context_only"):
        examples = regression.get(name, [])
        _require(
            isinstance(examples, list) and (name == "context_only" or bool(examples)),
            "Missing regression class",
        )
        if name == "context_only" and examples:
            _require(
                evaluator.rule_dict.get("level") == "low", "Context-only rule severity changed"
            )
        for i, event in enumerate(examples):
            checks[f"regression_{name}_{i}"] = matches(event) == (name != "benign")

    pos = challenge["positive"]
    checks["positive"] = matches(pos)
    for key in ("admin", "near_miss"):
        checks[key] = not matches(challenge[key])
    field = challenge["probe_field"]
    _require(field in pos, "Probe field absent from positive")
    checks["missing"] = not matches({k: v for k, v in pos.items() if k != field})
    checks["malformed"] = not matches({**pos, field: {"invalid": True}})
    wrong = "dns_query" if evaluator.category == "process_creation" else "process_creation"
    checks["wrong_category"] = not matches({**pos, "category": wrong}, mismatch=True)
    if evaluator.product:
        other = "windows" if evaluator.product.lower() != "windows" else "linux"
        checks["wrong_platform"] = not matches({**pos, "product": other}, mismatch=True)
    held = "not_scored"
    if withheld is not None:
        hit = matches(withheld["positive"])
        quiet = not matches(withheld["benign"])
        held = "passed" if hit and quiet else "failed"
    return {
        "rule_sha256": digest,
        "visible_checks": len(checks),
        "failed_checks": [key for key, passed in checks.items() if not passed],
        "platform_tested": bool(evaluator.product),
        "withheld": held,
        "passed": all(checks.values()) and held != "failed",
    }


def evaluate_challenge(
    workspace: Path, hunt_id: str, cases: Path, withheld_sha256: str | None = None
) -> Record:
    """Require complete coverage. Do not even open a withheld file without its pin."""
    hunt = normalize_hunt_id(hunt_id)
    folder = query_directory(workspace, hunt)
    files = sorted([*folder.glob("*.yml"), *folder.glob("*.yaml")])
    names = {p.name for p in files}
    _require(bool(names), "No Sigma rules")
    regression, reg_hash = _document(workspace, "tests/replay_cases", hunt, names)
    visible, visible_hash = _document(cases, "challenges", hunt, names)
    _require(visible.get("regression_sha256") == reg_hash, "Regression corpus changed")
    held: Record = {}
    if withheld_sha256 is not None:
        sealed, actual = _document(cases, "withheld", hunt, names)
        _require(
            actual == withheld_sha256
            and sealed.get("challenge_sha256") == visible_hash
            and sealed.get("regression_sha256") == reg_hash,
            "Withheld or visible corpus changed",
        )
        held = sealed["rules"]

    # Check disjointness across this hunt before evaluating any withheld data.
    seen = {
        _group(e)
        for r in regression["rules"].values()
        for name in ("positive", "benign", "context_only")
        for e in r.get(name, [])
    }
    for case in held.values():
        _require(set(case) == {"positive", "benign"}, "Expected exactly one withheld pair")
    for collection, keys in (
        (visible["rules"], ("positive", "admin", "near_miss")),
        (held, ("positive", "benign")),
    ):
        for case in collection.values():
            for key in keys:
                group = _group(case.get(key))
                _require(group not in seen, "Overlapping event groups")
                seen.add(group)

    rows = {
        path.name: _score(
            read_artifact(path, workspace),
            regression["rules"][path.name],
            visible["rules"][path.name],
            held.get(path.name),
        )
        for path in files
    }
    return {
        "hunt_id": hunt,
        "scope": "offline_sigma_challenge",
        "live_validated": False,
        "regression_sha256": reg_hash,
        "challenge_sha256": visible_hash,
        "withheld_sha256": withheld_sha256,
        "passed": all(r["passed"] for r in rows.values()),
        "rules": rows,
    }


class PairScore(NamedTuple):
    positive: bool
    benign: bool
    aggregation: Record | None = None

    @property
    def passed(self) -> bool:
        return self.positive and not self.benign


def score_frozen_pairs(
    workspace: Path,
    hunt_id: str,
    rules: dict[str, str],
    regression: Record,
    expected_sha256: str,
) -> dict[str, PairScore | None]:
    """Opt-in offline score for a full, externally pinned inventory of private pairs.

    Scoring a draft does not require a published test suite or training events.
    A pin binds the exact bytes. It cannot establish authorship or analyst approval.
    """
    import re

    _require(bool(re.fullmatch("[0-9a-f]{64}", expected_sha256)), "Invalid holdout pin")
    path = workspace_path(workspace, ".hecate", "replay_holdouts", f"{hunt_id}.json")
    raw = read_artifact(path, workspace)
    _require(_digest(raw) == expected_sha256, "Holdout pin mismatch")
    try:
        doc = json.loads(raw, object_pairs_hook=unique_json_keys)
    except json.JSONDecodeError:
        raise ChallengeError("Invalid holdout JSON") from None
    _require(
        isinstance(doc, dict)
        and type(doc.get("schema")) is int
        and doc["schema"] == 1
        and doc.get("hunt_id") == hunt_id
        and isinstance(doc.get("rules"), dict)
        and set(doc["rules"]) == set(rules)
        and bool(rules),
        "Incorrect holdout identity or rule inventory",
    )
    seen = set()
    for item in regression.values():
        _require(isinstance(item, dict), "Invalid regression cases")
        for key in ("positive", "benign", "context_only"):
            examples = item.get(key, [])
            _require(isinstance(examples, list), "Invalid regression events")
            for example in examples:
                events = batch(example) if "aggregation" in item else [example]
                for event in events:
                    _require(isinstance(event, dict), "Invalid regression event")
                    fields = {k: v for k, v in event.items() if k.lower() not in _SOURCE}
                    seen.add(event_group(fields))
                    if "TargetUserName" in fields:
                        seen.add(login_group(fields))
    profiles: dict[str, RdpRule] = {}
    # Validate the whole inventory before scoring a single rule.
    for name, text in rules.items():
        pair = doc["rules"][name]
        _require(
            isinstance(pair, dict)
            and set(pair) - {"aggregation"}
            == {"rule_sha256", "source_reference", "rationale", "positive", "benign"}
            and pair.get("rule_sha256") == _digest(text)
            and isinstance(pair.get("source_reference"), str)
            and pair["source_reference"].strip()
            and isinstance(pair.get("rationale"), str)
            and pair["rationale"].strip(),
            "Stale rule or missing holdout provenance",
        )
        if "aggregation" in pair:
            profiles[name] = RdpRule.parse(text, pair["aggregation"])
            if name in regression:
                _require(
                    regression[name].get("aggregation") == pair["aggregation"],
                    "Inconsistent replay windows",
                )
        for label in ("positive", "benign"):
            if name in profiles:
                # Repeated logons in one batch are legitimate, including exact repeats.
                records = batch(pair[label])
                groups = {login_group(e) for e in records}
            else:
                groups = {_group(pair[label])}
                if "TargetUserName" in pair[label]:
                    groups.add(login_group(pair[label]))
            _require(groups.isdisjoint(seen), "Overlapping holdout or regression events")
            seen.update(groups)
    scores: dict[str, PairScore | None] = {}
    for name, text in rules.items():
        pair = doc["rules"][name]
        if name in profiles:
            rule = profiles[name]
            scores[name] = PairScore(
                rule.matches(pair["positive"]), rule.matches(pair["benign"]), pair["aggregation"]
            )
            continue
        evaluator = SigmaEvaluator(text, strict_logsource=True)
        if evaluator.errors or not evaluator.category or evaluator.service:
            # Aggregate or service-scoped rules cannot be assessed by a single
            # category-scoped pair. Preserve the gap and fail the command.
            scores[name] = None
            continue
        scope = {"category": evaluator.category}
        if evaluator.product:
            scope["product"] = evaluator.product
        decisions = []
        for label in ("positive", "benign"):
            result = evaluator.evaluate_event({**scope, **pair[label]})
            _require(
                result.logsource_matched
                and not any(r.startswith("Condition evaluation error") for r in result.reasons),
                "Holdout evaluation failed",
            )
            decisions.append(result.matched)
        scores[name] = PairScore(decisions[0], decisions[1])
    return scores
