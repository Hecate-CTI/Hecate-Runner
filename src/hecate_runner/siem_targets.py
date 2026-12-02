"""Role-aware credential checks for SIEM and EDR query deployment targets."""

from __future__ import annotations

import os
from collections.abc import Iterable, Mapping

from hecate_agent.core.splunk_credentials import splunk_token

QUERY_TARGET_BY_SUFFIX: dict[str, str] = {
    ".kql": "sentinel_kql",
    ".cql": "crowdstrike_cql",
    ".leql": "rapid7_leql",
    ".s1ql": "sentinelone_s1ql",
    ".spl": "splunk_spl",
    ".eql": "elastic_eql",
}

KNOWN_SIEM_TARGETS: tuple[str, ...] = tuple(QUERY_TARGET_BY_SUFFIX.values())

# Targets whose live API credential check is a flat "any of these env vars is non-empty".
_SIMPLE_CREDENTIAL_ENV_VARS: dict[str, tuple[str, ...]] = {
    "crowdstrike_cql": ("FALCON_API_TOKEN", "FALCON_BEARER_TOKEN"),
    "rapid7_leql": ("RAPID7_API_KEY",),
    "sentinelone_s1ql": ("SENTINELONE_API_TOKEN",),
    "elastic_eql": ("ELASTIC_API_KEY",),
}


def _truthy(value: str | None) -> bool:
    return (value or "").strip().lower() in {"1", "true", "yes"}


def is_strict_credential_roles(env: Mapping[str, str] | None = None) -> bool:
    """Return True when Splunk read/write credential separation is strictly enforced."""
    values = os.environ if env is None else env
    return _truthy(values.get("HECATE_STRICT_CREDENTIAL_ROLES"))


def is_service_isolated(env: Mapping[str, str] | None = None) -> bool:
    """Return True when running inside an isolated Hecate systemd worker."""
    values = os.environ if env is None else env
    return (values.get("HECATE_SERVICE_ISOLATED") or "").strip() == "1"


def _has_any(values: Mapping[str, str], *keys: str) -> bool:
    return any(bool((values.get(key) or "").strip()) for key in keys)


def target_has_credentials(
    target: str,
    *,
    role: str = "write",
    env: Mapping[str, str] | None = None,
) -> bool:
    """Return True if live credentials for ``target`` and ``role`` are present in ``env``.

    Mirrors the credential checks in ``hecate_agent.core.query_deployer.QueryDeployer``
    and respects ``HECATE_STRICT_CREDENTIAL_ROLES`` for Splunk read/write separation.
    Unknown targets return True so callers can still surface explicit adapter errors.
    """
    if role not in {"read", "write"}:
        raise ValueError(f"Unknown SIEM credential role: {role!r}")

    values = os.environ if env is None else env
    tgt = (target or "").strip().lower()

    if tgt in _SIMPLE_CREDENTIAL_ENV_VARS:
        return _has_any(values, *_SIMPLE_CREDENTIAL_ENV_VARS[tgt])

    if tgt == "sentinel_kql":
        return (
            _has_any(values, "SENTINEL_WORKSPACE_ID")
            and _has_any(values, "SENTINEL_SUBSCRIPTION_ID")
            and _has_any(values, "SENTINEL_RESOURCE_GROUP")
            and _has_any(values, "SENTINEL_BEARER_TOKEN", "AZURE_ACCESS_TOKEN")
        )

    if tgt == "splunk_spl":
        if not _has_any(values, "SPLUNK_URL", "SPLUNK_HOST"):
            return False
        if splunk_token(role, env=values):
            return True
        if is_strict_credential_roles(values):
            return False
        return _has_any(values, "SPLUNK_PASSWORD")

    return True


def filter_configured_targets(
    targets: Iterable[str],
    *,
    role: str = "write",
    env: Mapping[str, str] | None = None,
) -> list[str]:
    """Return targets from ``targets`` that have live credentials for ``role``."""
    return [t for t in targets if target_has_credentials(t, role=role, env=env)]


def should_filter_wildcard_targets(
    *,
    role: str = "write",
    env: Mapping[str, str] | None = None,
) -> bool:
    """Return True when wildcard live SIEM operations should restrict to configured targets.

    Applies whenever service isolation / strict credential roles are active, or when
    at least one SIEM/EDR target already has credentials for ``role`` (so partial-fleet
    deployments do not spam errors for unconfigured platforms). Leaving unisolated,
    zero-credential environments unfiltered preserves mocked unit tests and surfaces
    explicit credential errors on misconfigured manual ``--live`` CLI runs.
    """
    values = os.environ if env is None else env
    if is_service_isolated(values) or is_strict_credential_roles(values):
        return True
    return any(
        target_has_credentials(target, role=role, env=values) for target in KNOWN_SIEM_TARGETS
    )


def is_isolated_read_only_worker(env: Mapping[str, str] | None = None) -> bool:
    """Return True when isolated/strict mode is active without SIEM write credentials."""
    values = os.environ if env is None else env
    if not (is_service_isolated(values) or is_strict_credential_roles(values)):
        return False
    return not any(
        target_has_credentials(target, role="write", env=values) for target in KNOWN_SIEM_TARGETS
    )
