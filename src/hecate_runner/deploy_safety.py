"""Fail-closed gates for live SIEM/EDR query deployment.

Dry-run / simulated deploy stays allowed so operators can preview. Live pushes
require a hunt record that is not publish-blocked, not activation-gated/parked,
and not still ``readiness: unvalidated``.
"""

from __future__ import annotations

import hashlib
import os
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import yaml
from hecate_agent.core.telemetry_mapping import _verified_contract_rows, environment_fields

from hecate_runner.generated_queries import generated_query_blockers
from hecate_runner.lifecycle import find_hunt_path, parse_hunt_frontmatter
from hecate_runner.workspace_paths import normalize_hunt_id, read_artifact


class DeployBlockedError(ValueError):
    """Live deploy refused because the hunt is not deploy-safe."""

    def __init__(self, hunt_id: str, reasons: list[str]) -> None:
        self.hunt_id = hunt_id
        self.reasons = list(reasons)
        joined = "; ".join(self.reasons) if self.reasons else "deploy safety check failed"
        super().__init__(f"Live deploy blocked for {hunt_id}: {joined}")


_BLOCKING_TAGS = frozenset({"parked", "activation-gate", "activation_gate"})
_SYNTHETIC_BAS_LABELS = frozenset(
    {
        "mock",
        "mock_fallback",
        "synthesized_probe",
        "synthesized-probe",
        "synthetic",
        "synthetic_probe",
        "synthetic-probe",
        "simulation",
    }
)


def _load_hunt_rules(workspace: Path, hunt_id: str) -> list[tuple[str, Any, bool]]:
    """Parse every YAML rule for a hunt once: ``(filename, parsed_doc, failed)``."""
    directory = Path(workspace) / "queries" / hunt_id
    loaded: list[tuple[str, Any, bool]] = []
    for path in sorted([*directory.glob("*.yml"), *directory.glob("*.yaml")]):
        try:
            rule = yaml.safe_load(read_artifact(path, workspace))
        except (OSError, ValueError, yaml.YAMLError):
            loaded.append((path.name, None, True))
        else:
            loaded.append((path.name, rule, False))
    return loaded


def load_verified_environment_fields(workspace: Path) -> dict[str, list[str]]:
    """Load verified telemetry contract fields once per batch audit."""
    profile = Path(workspace) / "knowledge" / "environment.md"
    try:
        environment = read_artifact(profile, workspace)
        return (
            environment_fields(environment)
            if _verified_contract_rows(environment) is not None
            else {}
        )
    except (OSError, ValueError):
        return {}


def evidence_quality_blockers(
    workspace: Path,
    hunt_id: str,
    metadata: dict[str, Any],
    *,
    rules: list[tuple[str, Any, bool]] | None = None,
) -> list[str]:
    """Reject contradictory validation claims and explicitly failed rule holdouts."""
    reasons: list[str] = []
    bas_verified = metadata.get("bas_verified") is True or str(
        metadata.get("bas_verified") or ""
    ).strip().lower() in {"true", "yes", "1"}
    bas_not_live = metadata.get("bas_live") is False or str(
        metadata.get("bas_live") or ""
    ).strip().lower() in {"false", "no", "0"}
    synthetic_provider = str(metadata.get("bas_provider") or "").strip().lower()
    synthetic_type = str(metadata.get("bas_type") or "").strip().lower()
    if bas_verified and (
        bas_not_live
        or str(metadata.get("bas_fidelity_scope") or "").strip().lower() == "smoke_check"
        or synthetic_provider in _SYNTHETIC_BAS_LABELS
        or synthetic_type in _SYNTHETIC_BAS_LABELS
        or str(metadata.get("bas_status") or "").strip().lower()
        in {"simulation_match", "smoke_check_match"}
    ):
        reasons.append("BAS is marked verified despite synthetic, mock, or smoke-check evidence")
    parsed_rules = rules if rules is not None else _load_hunt_rules(workspace, hunt_id)
    for name, rule, failed in parsed_rules:
        if failed:
            reasons.append(f"cannot verify validation status for rule {name}")
            continue
        if isinstance(rule, dict) and str(
            rule.get("x_hecate_synthetic_holdout_status") or ""
        ).lower() in {"failed", "error"}:
            reasons.append(f"withheld synthetic holdout failed for rule {name}")
    return reasons


def _hash_telemetry_blockers(
    workspace: Path,
    hunt_id: str,
    *,
    rules: list[tuple[str, Any, bool]] | None = None,
    env_fields: dict[str, list[str]] | None = None,
) -> list[str]:
    """Require verified image-hash fields before deploying image-hash rules.

    A synthetic match or a zero-result probe cannot establish sensor coverage.
    Only the relevant verified contract row counts; a similarly named field in
    a different event family does not prove process/image-load coverage.
    """
    parsed_rules = rules if rules is not None else _load_hunt_rules(workspace, hunt_id)
    requirements: set[tuple[str, str]] = set()
    for name, rule, failed in parsed_rules:
        if failed:
            return [f"cannot verify telemetry for rule {name}"]
        if not isinstance(rule, dict):
            continue
        category = str((rule.get("logsource") or {}).get("category") or "").lower()
        if category not in {"process_creation", "image_load"}:
            continue
        detection = rule.get("detection") or {}
        if not isinstance(detection, dict):
            continue

        def hash_fields(value: Any) -> set[str]:
            if isinstance(value, dict):
                result: set[str] = set()
                for key, child in value.items():
                    field = str(key).split("|", 1)[0].lower()
                    if field in {"hashes", "sha256", "sha1", "md5"}:
                        result.add(field)
                    result.update(hash_fields(child))
                return result
            if isinstance(value, list):
                return set().union(*(hash_fields(child) for child in value))
            return set()

        requirements.update((category, field) for field in hash_fields(detection))
    if not requirements:
        return []
    documented = (
        env_fields if env_fields is not None else load_verified_environment_fields(workspace)
    )
    reasons = []
    for category, required_field in sorted(requirements):
        family = ("process",) if category == "process_creation" else ("image", "module")
        fields = {
            field.lower()
            for label, names in documented.items()
            if any(word in label.lower() for word in family)
            for field in names
        }
        if required_field not in fields:
            reasons.append(
                f"{category} image-hash field {required_field} is not verified in environment profile"
            )
    return reasons


def _tag_set(frontmatter: dict[str, Any]) -> set[str]:
    raw = frontmatter.get("tags") or []
    if isinstance(raw, str):
        raw = [raw]
    if not isinstance(raw, list):
        return set()
    return {str(tag).strip().lower() for tag in raw if str(tag).strip()}


def release_query_blockers(workspace: Path, hunt_id: str, metadata: dict[str, Any]) -> list[str]:
    """Check every release artifact against the inventory bound by the hunt review."""
    expected = metadata.get("query_sha256")
    if not isinstance(expected, dict) or not expected:
        return ["release query inventory missing"]
    directory = Path(workspace) / "queries" / hunt_id
    try:
        actual = {}
        for path in directory.iterdir():
            if path.is_symlink() or not path.is_file():
                return ["unexpected release query entry"]
            actual[path.name] = hashlib.sha256(read_artifact(path, workspace).encode()).hexdigest()
    except (OSError, ValueError, UnicodeError):
        return ["release query inventory unreadable"]
    if actual != expected:
        return ["release query inventory changed since review"]
    return []


def live_deploy_blockers(
    workspace: Path,
    hunt_id: str,
    *,
    hunt_path: Path | None = None,
    env_fields: dict[str, list[str]] | None = None,
) -> list[str]:
    """Return human-readable reasons a live deploy must not proceed (empty = ok)."""
    try:
        norm_id = normalize_hunt_id(hunt_id)
    except ValueError:
        return [f"invalid hunt id {hunt_id!r}"]

    resolved_hunt = hunt_path if hunt_path is not None else find_hunt_path(Path(workspace), norm_id)
    if resolved_hunt is None:
        return ["hunt markdown not found; cannot verify publish_check/readiness before a live push"]

    try:
        content = read_artifact(resolved_hunt, Path(workspace))
    except OSError as exc:
        return [f"could not read hunt file ({exc})"]

    fm, _, _ = parse_hunt_frontmatter(content)
    reasons: list[str] = []

    publish_check = str(fm.get("publish_check") or "").strip().lower()
    if publish_check != "pass":
        reasons.append(f"publish_check={publish_check or 'missing'}")
    if fm.get("review_decision") != "approved":
        reasons.append("explicit analyst approval required (review_decision=approved)")
    if "release_tier" in fm or "query_sha256" in fm:
        if fm.get("status") != "active":
            reasons.append("release requires active status")
        reasons.extend(release_query_blockers(workspace, norm_id, fm))

    from hecate_runner.source_review import source_review_blocker

    if blocker := source_review_blocker(content, fm):
        reasons.append(blocker)

    tags = _tag_set(fm)
    blocked_tags = sorted(tags & _BLOCKING_TAGS)
    if blocked_tags:
        reasons.append("tags include " + ", ".join(blocked_tags))

    readiness = str(fm.get("readiness") or "").strip().lower()
    if readiness == "unvalidated":
        reasons.append("readiness=unvalidated")

    status = str(fm.get("status") or "").strip().lower()
    if status in {"planning", "suppressed", "retired", "deprecated"}:
        reasons.append(f"status={status}")

    parsed_rules = _load_hunt_rules(Path(workspace), norm_id)
    reasons.extend(
        _hash_telemetry_blockers(
            Path(workspace), norm_id, rules=parsed_rules, env_fields=env_fields
        )
    )
    reasons.extend(evidence_quality_blockers(Path(workspace), norm_id, fm, rules=parsed_rules))
    reasons.extend(generated_query_blockers(Path(workspace), norm_id))
    reasons.extend(backtest_blockers(Path(workspace), norm_id))
    return reasons


def backtest_blockers(workspace: Path, hunt_id: str, *, settings: Any | None = None) -> list[str]:
    """Fail closed when a required backtest is missing/stale or a fresh backtest failed the noise gate."""
    from hecate_runner.backtest import load_backtest_report

    require_bt = (
        bool(getattr(settings, "require_backtest", False))
        if settings is not None
        else os.getenv("HECATE_RUNNER_REQUIRE_BACKTEST", "").strip().lower() in {"1", "true", "yes"}
    )
    max_age_raw = (
        getattr(settings, "backtest_max_age_days", None)
        if settings is not None
        else os.getenv("HECATE_RUNNER_BACKTEST_MAX_AGE_DAYS")
    )
    try:
        max_age_days = max(1, int(max_age_raw or 7))
    except ValueError:
        max_age_days = 7

    report = load_backtest_report(Path(workspace), hunt_id)
    if report is None:
        if require_bt:
            return [
                f"backtest required before live deploy (run `hecate-runner backtest {hunt_id}`)"
            ]
        return []

    stale = False
    if report.executed_at:
        try:
            ran = datetime.fromisoformat(report.executed_at)
            if ran.tzinfo is None:
                ran = ran.replace(tzinfo=UTC)
            stale = (datetime.now(UTC) - ran).total_seconds() > max_age_days * 86400
        except ValueError:
            stale = True

    if report.verdict == "noisy" and not stale:
        return [
            f"backtest failed noise gate (max {report.max_rule_daily_hit_rate}/day > "
            f"{report.max_daily_hits}/day threshold)"
        ]
    if not require_bt:
        return []
    if stale:
        return [f"backtest report is older than {max_age_days}d; re-run before live deploy"]
    if report.verdict != "clean":
        return [f"backtest verdict is {report.verdict!r} ({report.detail or 'not clean'})"]
    return []


def assert_live_deploy_allowed(workspace: Path, hunt_id: str) -> None:
    """Raise ``DeployBlockedError`` when a live SIEM/EDR push must not proceed."""
    reasons = live_deploy_blockers(workspace, hunt_id)
    if reasons:
        raise DeployBlockedError(hunt_id, reasons)
