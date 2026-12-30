"""Review and refresh native artifacts for one generated Sigma revision."""

from __future__ import annotations

import logging
from contextlib import suppress
from pathlib import Path
from typing import Any

log = logging.getLogger("hecate_runner.native_queries")


def remove_rule_artifacts(rule_path: Path, *, workspace: Path | None = None) -> None:
    """Remove a rule YAML and its known native query siblings using pinned I/O when available."""
    from hecate_agent.core.sigma_transpiler import SigmaTranspiler

    extensions = {rule_path.suffix} | {
        str(meta["extension"]) for meta in SigmaTranspiler.TARGET_METADATA.values()
    }
    for ext in sorted(e for e in extensions if e):
        sibling = rule_path.with_suffix(ext)
        if workspace is not None:
            try:
                from hecate_runner.workspace_paths import remove_artifact

                remove_artifact(sibling, workspace=workspace)
            except (OSError, ValueError) as exc:
                log.warning("Could not remove stale artifact %s: %s", sibling.name, exc)
        else:
            with suppress(OSError):
                if sibling.is_file() or sibling.is_symlink():
                    sibling.unlink()


def write_query_if_changed(path: Path, query: str) -> bool:
    try:
        from hecate_agent.core.sigma_transpiler import write_query_if_changed as write
    except ImportError:
        # Older Core still converts correctly; retain no-op writes in Runner.
        content = query.strip() + "\n"
        try:
            if path.read_text(encoding="utf-8") == content:
                return False
        except (FileNotFoundError, UnicodeError):
            pass
        path.write_text(content, encoding="utf-8")
        return True
    return write(path, query)


def transpile_and_write_native(
    rule_path: Path, rule_yaml: str, *, workspace: Path | None = None
) -> dict[str, Any]:
    import yaml
    from hecate_agent.api import transpile_sigma_rule
    from hecate_agent.core.sigma_transpiler import write_generated_rule

    from hecate_runner.draft_quality import rule_problem

    try:
        document = yaml.safe_load(rule_yaml)
    except yaml.YAMLError as exc:
        raise ValueError("Malformed Sigma YAML") from exc
    if not isinstance(document, dict) or not isinstance(document.get("detection"), dict):
        raise ValueError("Expected a Sigma detection mapping")
    reason = rule_problem(document, rule_path.name, check_translation=False)
    if reason:
        raise ValueError(reason)
    results = transpile_sigma_rule(rule_yaml)
    if not any(r.success and r.query and r.query.strip() for r in results.values()):
        raise ValueError("No native query could be generated for this Sigma rule")
    if workspace is None:
        write_generated_rule(rule_path, rule_yaml, results)
    else:
        from functools import partial

        from hecate_runner.workspace_paths import read_artifact, remove_artifact, write_artifact

        write_generated_rule(
            rule_path,
            rule_yaml,
            results,
            read=partial(read_artifact, workspace=workspace),
            write=partial(write_artifact, workspace=workspace),
            remove=partial(remove_artifact, workspace=workspace),
        )
    return results
