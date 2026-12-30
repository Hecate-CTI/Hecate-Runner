"""Offline brief-to-pilot packaging. Matching is conservative and all-or-nothing."""

from __future__ import annotations

import hashlib
import io
import json
import os
import uuid
import zipfile
from contextlib import suppress
from pathlib import Path
from typing import Annotated, Any

import typer
import yaml
from hecate_agent.agents.llm.sigma.enterprise import EnterpriseRule, enterprise_rule
from hecate_agent.agents.llm.sigma.linux_events import LinuxEvent, linux_event
from hecate_agent.agents.llm.sigma_generator import SigmaGenerationInput, SigmaGeneratorAgent
from hecate_agent.core.behavior_extraction import report_passages
from hecate_agent.core.sigma_evaluator import SigmaEvaluator
from hecate_agent.core.sigma_transpiler import SigmaTranspiler

from hecate_runner.draft_quality import rule_problem
from hecate_runner.enterprise_controls import check_sigma, corpus, corpus_key
from hecate_runner.report_input import read_report

DATA = Path(__file__).parent / "pack_data"
RUNTIME = (
    "pilot.py",
    "correlation.py",
    "schedule.py",
    "summary.py",
    "task_fields.py",
    "reader-role.example.json",
    "scope.example.json",
    "LICENSE",
)


def _resource(name: str) -> bytes:
    path = DATA / name
    if not path.exists():
        repo = DATA.parents[2]
        path = repo / name if name == "LICENSE" else repo / "deploy/hunt-pilot" / name
    return path.read_bytes()


def _json(obj: object) -> bytes:
    return (json.dumps(obj, indent=2, sort_keys=True, ensure_ascii=False) + "\n").encode()


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _compile(profile: LinuxEvent, text: str) -> tuple[bytes, bytes]:
    # Standalone compilation never enables providers or loads site credentials.
    request = SigmaGenerationInput(
        hypothesis=profile.question,
        threat_intel=text,
        techniques=[profile.technique],
        platforms=["Linux"],
        references=[profile.source],
    )
    result = SigmaGeneratorAgent(llm_enabled=False).execute(request)
    if not result.success or not result.data or result.data.rejected or len(result.data.rules) != 1:
        raise ValueError(f"{profile.code} did not produce a single accepted rule")
    rule = result.data.rules[0]
    doc = yaml.safe_load(rule.rule_yaml)
    if (
        rule.origin != "deterministic"
        or doc["tags"] != ["attack." + profile.technique.lower()]
        or doc["logsource"] != {"product": "linux", "category": profile.category}
        or doc["detection"] != profile.detection()
    ):
        raise ValueError(f"{profile.code} scope changed")
    # A byte-identical selection keeps its identity between builds.
    doc["id"] = str(uuid.uuid5(uuid.NAMESPACE_URL, profile.source + _sha(_json(doc["detection"]))))
    doc.pop("date", None)
    raw = yaml.safe_dump(doc, sort_keys=False, allow_unicode=True)
    problem = rule_problem(doc, profile.code + ".yml")
    if problem:
        raise ValueError(f"{profile.code}: {problem}")
    q = SigmaTranspiler().transpile(raw, ["elastic_eql"])["elastic_eql"]
    if not q.success or not q.query or not q.query.strip():
        raise ValueError(f"{profile.code} failed Elastic translation")
    return raw.encode(), (q.query.strip() + "\n").encode()


def path_controls(p: LinuxEvent) -> list[dict[str, Any]]:
    """Generate boundary cases from literal arguments independently of the EQL renderer."""
    process = p.kind == "process"
    path = p.paths[-1]
    target = "process.executable" if process else "file.path"
    base = {
        "host.id": p.code,
        "host.os.type": "linux",
        "event.category": "process" if process else "file",
        "event.type": {"process": "start", "write": "change", "delete": "deletion"}[p.kind],
        target: path,
    }
    if process:
        base["process.parent.executable"] = p.paths[0]
    else:
        base["file.type"] = "file"
    cases: list[tuple[str, bool, dict[str, str | None]]] = [
        ("match", True, {}),
        ("outside", False, {"host.id": "lin-other"}),
        ("wrong-os", False, {"host.os.type": "macos"}),
        ("missing", False, {target: None}),
        ("prefix", False, {target: "/tmp" + path}),
        ("suffix", False, {target: path + ".old"}),
        ("wrong-action", False, {"event.type": "end" if process else "access"}),
        ("category", False, {"event.category": "file" if process else "process"}),
    ]
    if process:
        cases.append(("wrong-parent", False, {"process.parent.executable": p.paths[0] + ".old"}))
    else:
        cases.append(("directory", False, {"file.type": "dir"}))
        cases.append(("creation", p.kind == "write", {"event.type": "creation"}))
        cases.append(
            ("opposite", False, {"event.type": "deletion" if p.kind == "write" else "change"})
        )
    return [
        {
            "id": p.code + "-" + label,
            "expected": p.code if hit else None,
            "fields": {**base, **diff},
        }
        for label, hit, diff in cases
    ]


def verify_controls(profile: LinuxEvent, raw: bytes, rows: list[dict[str, Any]]) -> None:
    evaluator = SigmaEvaluator(raw.decode())
    expected = {row["id"] for row in rows if row["expected"] == profile.code}
    if (
        not expected
        or len({row["id"] for row in rows}) != len(rows)
        or (not profile.paths and (len(expected) != 4 or len(rows) != 128))
    ):
        raise ValueError("Incomplete or duplicate controls")
    found = set()
    for row in rows:
        fields = row["fields"]
        if (
            fields["host.id"] != (profile.code if profile.paths else "lin-a")
            or fields["host.os.type"] != "linux"
        ):
            continue
        if fields["event.category"] != ("process" if profile.kind == "process" else "file"):
            continue
        # Sigma fields before the ECS mapping. The scope and event family belong
        # to the source selection, not to the Sigma condition itself.
        event = {
            **fields,
            "TargetFilename": fields.get("file.path"),
            "Image": fields.get("process.executable"),
            "ParentImage": fields.get("process.parent.executable"),
        }
        if evaluator.matches(event):
            found.add(row["id"])
    if found != expected or evaluator.errors:
        raise ValueError(f"{profile.code} failed exact control replay")


def _guide(rule: EnterpriseRule, reference: str) -> bytes:
    intro = f"# {rule.code} | {rule.title}\n\nExperimental review candidate. "
    intro += "Inspect the [EQL](rule.eql) and confirm the selected scope with the source owner. "
    intro += "Template choices and ATT&CK mappings are local hypotheses.\n\n"
    if rule.values:
        instructions = {
            "WIN-01": "Verify direct parentage on a Windows process start. Require full paths and check the signer, deployment history and owner. The basename alone cannot identify the program.",
            "AD-01": "Check group additions in Security 4728 and 4756. The RID can repeat across domains. Resolve the full group SID and verify the member, group sensitivity and approved access change.",
            "M365-02": "Verify a successful application grant for Microsoft Graph against the normalized directory audit record. Check the permission definition, resource ID, client identity and approval. Delegated grants are outside scope.",
            "RANS-01": "Verify the Sysmon 13 service Start value, active control set, writer and change ticket. Check the last successful backup and approved maintenance. A disabled setting alone does not establish disruption.",
        }
        reference = (
            "## Observe and check\n\n"
            + instructions[rule.profile]
            + "\n\nRequired fields include "
            + ", ".join(rule.fields)
            + ". Check approved automation and known benign controls."
        )
    return (
        intro
        + reference
        + "\n\n## Keep\n\nRecord the query revision, event references, gaps and disposition privately. Review validation.json for this build. Leave paging off.\n"
    ).encode()


def build(briefs: Path, *, lab: bool = False, reports: bool = False) -> bytes:
    if briefs.is_symlink() or not briefs.is_dir():
        raise ValueError("Supply a regular directory of briefs or reports")
    rows = json.loads(_resource("linux-controls.json"))
    files = {name: _resource(name) for name in RUNTIME}
    selected: dict[str, tuple[LinuxEvent, str]] = {}
    enterprise: dict[str, EnterpriseRule] = {}
    provenance: dict[str, list[dict[str, Any]]] = {}
    unselected = 0
    sources: dict[str, dict[str, int]] = {}
    for path in sorted(briefs.iterdir()):
        if path.suffix not in ({".txt", ".json"} if reports else {".txt"}):
            continue
        digest, text = read_report(path, reports=reports)
        if reports and digest in sources:
            continue
        passages = (
            [(p.text, reason) for p, reason in report_passages(text)] if reports else [(text, "")]
        )
        summary = {"passages": len(passages), "matched": 0}
        sources[digest] = summary
        for number, (passage, reason) in enumerate(passages, 1):
            if reports and (
                reason
                or len(passage) > 750
                or len(passage) < 15
                or passage.startswith(("`", "{", "<", ">"))
            ):
                unselected += 1
                continue
            profile = linux_event(passage)
            candidate = enterprise_rule(passage)
            if (not profile and not candidate) or (profile and candidate):
                if reports:
                    unselected += 1
                    continue
                raise ValueError(
                    f"{path.name}: unsupported or ambiguous evidence, review with draft"
                )
            if profile:
                code = profile.code
                selected.setdefault(code, (profile, passage))
            elif candidate:
                code = candidate.code
                enterprise.setdefault(code, candidate)
            else:
                raise ValueError("No source match")
            if code in provenance and not reports:
                raise ValueError(f"Multiple briefs target {code}. Consolidate before building.")
            summary["matched"] += 1
            provenance.setdefault(code, []).append(
                {
                    "source": digest,
                    "passage_number": number,
                    "passage": "sha256:" + _sha(passage.encode()),
                }
            )
    if not provenance:
        raise ValueError(
            f"No supported evidence across {len(sources)} sources. Review the unsupported inputs."
        )
    if reports:
        files["evidence.json"] = _json(
            {"sources": sources, "unselected_passages": unselected, "candidates": provenance}
        )
    extra = {code: path_controls(p) for code, (p, _) in selected.items() if p.paths}
    catalog = {}
    options = {}
    queries = {}
    index = []
    for code, (p, text) in sorted(selected.items()):
        raw, q = _compile(p, text)
        verify_controls(p, raw, extra.get(code, rows))
        queries[code] = q.decode()
        fields = ["@timestamp", "event.type", "event.category", "host.id", "host.os.type"]
        fields += (
            ["process.executable", "process.parent.executable"]
            if p.kind == "process"
            else ["file.path", "file.type"]
        )
        catalog[code] = {
            "title": p.title,
            "fields": sorted(fields),
            "technique": p.technique,
            "source_digest": "sha256:" + _sha(q),
            "brief_digest": "sha256:" + _sha(text.encode()),
        }
        options[code] = {"index": "replace-exact-data-stream", "host.id": ["REPLACE_HOST_ID"]}
        files[f"hunts/{code}/rule.eql"] = q
        files[f"hunts/{code}/rule.yml"] = raw
        files[f"hunts/{code}/Hunt.md"] = f"""# {code} | {p.title}

## Learn

{p.question}

{p.context} [ATT&CK {p.technique}]({p.source}). The specific selectors are local design choices.

## Observe

Verify {", ".join(fields)} on the same event. Confirm stable IDs and full case-preserving paths.

## Check

Review [Sigma](rule.yml) and [Elastic EQL](rule.eql) with the source owner. {p.triage}

Expected alternatives include the following. {p.benign}

## Keep

{p.limits} Record private event references, gaps, change approval and disposition.
""".encode()
        index.append(f"- [{code} · {p.title}](hunts/{code}/Hunt.md)")
    datasets: dict[str, dict[str, Any]] = {}
    checks: dict[str, Any] = {}
    if enterprise:
        guides = json.loads(_resource("enterprise-guides.json"))
        for code, rule in sorted(enterprise.items()):
            key = corpus_key(rule)
            if key not in datasets:
                datasets[key] = corpus(rule)
            data = datasets[key]
            check_sigma(rule, data)
            q = (rule.eql + "\n").encode()
            ref = guides[rule.profile]
            files[f"hunts/{code}/rule.eql"] = q
            files[f"hunts/{code}/Hunt.md"] = _guide(rule, ref["guide"])
            if rule.sigma:
                files[f"hunts/{code}/rule.yml"] = rule.sigma.encode()
            options[code] = ref["options"]
            catalog[code] = {
                "title": rule.title,
                "fields": list(rule.fields),
                "techniques": list(rule.techniques),
                "profile": rule.profile,
                "mode": "literal" if rule.values else "profile",
                "source_digest": "sha256:" + _sha(q),
                "brief_digest": provenance[code][0]["passage"],
            }
            checks[code] = {
                "sigma": "passed" if rule.sigma else "native EQL",
                "expected": data["expected"][code],
                "records": len(data["rows"]),
            }
            index.append(f"- [{code} · {rule.title}](hunts/{code}/Hunt.md)")
    if lab:
        from hecate_runner.pack_lab import replay

        replay(queries, rows, extra, rules=list(enterprise.values()), datasets=datasets)
    scope = json.loads(files["scope.example.json"])
    first = min(provenance)
    scope["hunts"] = {first: options[first]}
    files["scope.example.json"] = _json(scope)
    files["catalog.json"] = _json(catalog)
    files["hunt-options.json"] = _json(options)
    files["validation.json"] = _json(
        {
            "status": "review",
            "sources": "synthetic",
            "records": (len(rows) if len(selected) > len(extra) else 0)
            + sum(len(d["rows"]) for d in datasets.values())
            + sum(len(v) for v in extra.values()),
            "ssh_writer_controls": 12 if lab and "LIN-01" in queries else 0,
            "elastic_version": "8.17.4" if lab else None,
            "sigma": "passed" if not enterprise else "see per-rule checks",
            **(
                {"enterprise": checks, "linux_sigma": "passed" if selected else "absent"}
                if enterprise
                else {}
            ),
            **({"unselected_passages": unselected} if reports else {}),
            "elastic": "passed" if lab else "pending",
            "expected_ids": {
                code: sorted(r["id"] for r in extra.get(code, rows) if r["expected"] == code)
                for code in selected
            },
        }
    )
    files["README.md"] = (
        ("# Hecate • Hunt review pack\n\n" if enterprise else "# Hecate • Linux review pack\n\n")
        + "\n".join(index)
        + "\n\n"
        + _resource("pack-guide.md").decode()
    ).encode()
    return review_archive(files, root="Hecate-Review" if enterprise else "Hecate-Linux")


def review_archive(files: dict[str, bytes], *, root: str = "") -> bytes:
    """One deterministic archive writer. Keep existing private and pilot manifest formats."""
    prefix = root + "/" if root else ""
    digest_prefix = "sha256:" if root else ""
    manifest = {k: digest_prefix + _sha(v) for k, v in files.items()}
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        for name, payload in sorted({**files, "manifest.json": _json(manifest)}.items()):
            info = zipfile.ZipInfo(prefix + name)
            info.external_attr = 0o600 << 16
            z.writestr(info, payload)
    return buf.getvalue()


def save_review(output: Path, data: bytes) -> None:
    with os.fdopen(os.open(output, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as stream:
        try:
            stream.write(data)
            stream.flush()
        except BaseException:
            with suppress(OSError):
                output.unlink(missing_ok=True)
            raise


def generate_pack(
    briefs: Path,
    output: Path,
    telemetry: Annotated[
        Path | None,
        typer.Option(
            help="Use declared telemetry for report review. Private input uses the local model only."
        ),
    ] = None,
    behaviors: Annotated[
        Path | None, typer.Option(help="Reuse verified extraction with --telemetry.")
    ] = None,
    reports: bool = typer.Option(
        False,
        "--reports",
        help="Select supported passages, consolidate repeated hunts and record coverage in evidence.json.",
    ),
    lab: bool = typer.Option(
        False,
        "--lab",
        help="Check exact event IDs in a disposable, network-isolated Elastic container.",
    ),
    provider: Annotated[
        str | None,
        typer.Option(
            help="Override LLM provider (e.g. litellm, bedrock, ollama, openai; use anthropic/<model> via litellm)."
        ),
    ] = None,
    model: Annotated[
        str | None,
        typer.Option(help="Override LLM model (e.g. anthropic/claude-sonnet-5-5)."),
    ] = None,
    local: Annotated[
        bool,
        typer.Option("--local", help="Force local Ollama loopback with no cloud credentials."),
    ] = False,
    public_by: Annotated[
        str,
        typer.Option("--public-by", metavar="NAME", help="Your name, to label the source public."),
    ] = "",
) -> None:
    """Build a review ZIP. Only --telemetry without saved evidence calls a model: the local one unless the source is public."""
    if telemetry is not None:
        if reports:
            raise typer.BadParameter("--reports cannot be combined with --telemetry")
        from hecate_runner.commands.composition import compile_command

        compile_command(
            briefs,
            output,
            telemetry,
            behaviors,
            16,
            128000,
            lab=lab,
            provider=provider,
            model=model,
            local=local,
            public_by=public_by,
        )
        return
    if behaviors is not None:
        raise typer.BadParameter("Supply --telemetry to replay saved evidence")
    try:
        if (
            output.suffix != ".zip"
            or output.exists()
            or output.is_symlink()
            or not output.parent.is_dir()
        ):
            raise ValueError("Choose a new .zip file in an existing directory")
        data = build(briefs, lab=lab, reports=reports)
        if reports:
            with zipfile.ZipFile(io.BytesIO(data)) as package:
                report = json.loads(
                    package.read(
                        next(n for n in package.namelist() if n.endswith("/evidence.json"))
                    )
                )
                typer.echo(
                    f"{len(report['candidates'])} candidate(s), {report['unselected_passages']} unselected passage(s). Review evidence.json."
                )
        save_review(output, data)
        typer.echo(f"Review package {output}  SHA256 {_sha(data)}")
    except (ValueError, RuntimeError, OSError) as exc:
        typer.echo(f"HOLD {exc}", err=True)
        raise typer.Exit(code=1) from exc
