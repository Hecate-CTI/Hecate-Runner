# Hecate system architecture

Core supplies the functional engine; Runner coordinates work. The selected
workspace supplies enterprise knowledge and stores content/results. Public is a
shared catalog and starter workspace. `.github` supplies organization docs.

```mermaid
flowchart LR
    Feeds[Configured intelligence sources] --> Intake[Runner intake and scheduling]
    Intake --> Core[Core research and detection API]
    Core --> Workspace[Selected workspace]
    Workspace --> Sweeps[Runner active-hunt sweeps and approvals]
    Sweeps --> SIEM[Configured query backend]
    Workspace --> Review[Publication review and outboxes]
    Review --> Dest[Explicit GitHub or MISP destination]
    Workspace --> Replay[Synthetic rule replay]
    Workspace --> BAS[Opt-in pinned Linux BAS lab]
    Workspace --> Monitor[Core monitor and Runner Slack]
```

## How a report becomes a hunt

For [telemetry-based composition](COMPILE-HUNTS.md), Core checks evidence
against the source, matches actions to declared streams, then emits candidate
queries and explicit gaps. Runner packages these in a local review ZIP.
[Try the offline example](first-hunt/README.md).

The separate [public report workflow](REPORT-HUNTS.md) writes individual
planning hunts. The lab can check execution or run synthetic controls.
An analyst reviews the evidence before an approved pack can be exported.
Neither pack command schedules a sweep or deploys an alert.

## Code and state boundaries

| Component | Owns |
| --- | --- |
| [Core](https://github.com/Hecate-CTI/Hecate-Core) | Agents, grounding, Sigma/transpilation, workspace readers, CLI, monitor |
| [Runner](../src/hecate_runner/) | Intake, quotas, scheduling, approvals, providers, BAS, notification/publication |
| [Public](https://github.com/Hecate-CTI/Hecate-Public) | Shareable hunts, research, query artifacts and starter knowledge |
| Selected private workspace | Enterprise environment contract, guidance, interactive `.env`, findings, execution ledger and `.hecate/` state |
| Isolated systemd services | Role env under `/etc/hecate/*.env` (workspace dotenv disabled) |

A shared interpreter is needed for Runner's in-process Core integration. Export
`HECATE_WORKSPACE` before invoking either application. Existing environment
variables and a cwd `.env` can override selected-workspace dotenv values. Neither
installation nor repository adjacency automatically creates a symlink or merges
knowledge from another workspace. Autonomous nodes keep service secrets in
`/etc/hecate`; see [SERVICES.md](SERVICES.md).

## Independent operating paths

1. Existing-hunt sweeps read active hunt/query content and execute configured
   backend queries under count-first gates and approval policy. New CTI research
   and H-file generation are not required. Optional findings/pivots can use models.
2. CTI generation polls configured sources, triages/deduplicates content, reserves
   quotas, gathers evidence/research, proposes hypotheses and writes planning hunts
   and candidate detections. Reference-only sources remain capability references.
3. Maintenance retries publication jobs, runs configured drift audits and dispatches
   reminders independently of generation. An outbox retry does not redraft a hunt.
4. Slack Socket Mode handles interactive actions. A foreground Core monitor reads
   workspace evidence and metrics; it is not an execution service.

The generation implementation is split across `orchestrator_intake.py`,
`orchestrator_grounding.py`, `orchestrator_rules.py`,
`orchestrator_validation.py` and `orchestrator_publishing.py`. Review and
conversion results can be reused when their exact inputs match; source-backed
checks still apply after reuse.

Metrics reports stream `logs/stage_metrics.jsonl` once to calculate the selected
window and UTC daily spend. Each read stops at the file size captured at open;
concurrent appends appear in the next report. Missing usage remains unavailable.
Unreadable or truncated histories show unavailable totals; malformed entries are
logged and skipped. Summary costs are rounded after summing across sources.

## Evidence boundaries

| Outcome | What is established |
| --- | --- |
| Synthetic replay / `simulation_match` | The evaluator matched synthetic samples; no command executed |
| `simulation_no_match` / unsupported simulation | Offline samples did not match or cannot evaluate that query |
| `smoke_check_match` | Limited lab behavior matched; attack technique coverage remains unverified |
| Local sensor + Sigma | Independently observed scoped lab events matched the actual rule |
| `query_match` | A native search returned matches; it is not an alert firing |
| SIEM alert proof | A correlated fired-alert record and that alert job's marked results establish the specific run |

The unattended lab path permits only pinned reviewed Linux procedures and checks
isolation, allowlists, rule compatibility, independent observations and cleanup.
A technique tag alone grants no execution or validation credit. Mock fallback is
opt-in; disable it when live-unavailable cases must fail or skip. Windows/cloud
execution and arbitrary Atomic command execution are not implied.

Replay holdouts are synthetic and cannot estimate production false-positive
rates. Local BAS and replay scorecards stay separate. See [BAS automation](BAS_AUTOMATION.md)
for procedure fidelity, shared execution locks, quarantine and fired-alert proof.

### Hunt finding correlation

Composite sweep stages are query metadata and may be inferred from filenames.
Events sharing a host, account or IP within a time window form an investigation
candidate; this does not establish a causal chain, malicious intent or a true
positive. Correlation produces a `suspicious` finding with a pivot recommendation
and an uncalibrated routing score, without the former stage-count confidence boost.
The legacy sequence confirmation and boost fields remain false and zero.

Correlation searches sliding windows independently per hunt, backend and entity.
Invalid or absent event timestamps are excluded from temporal correlation;
normalization preserves missing event time instead of substituting processing
time. Duplicate event IDs or source observations cannot provide a second stage.
The strongest window per entity is retained for triage. Optional model triage
also proposes findings for verification: a model-generated `true_positive` is
held as `suspicious`, with a pivot recommendation and an explicit qualification.
These changes do not retroactively rewrite historical findings.

## Publication and operations

GitHub publishing needs an explicit destination and approved policy. A public PR
already exposes content, so exact-snapshot privacy/redistribution review precedes
upload. Promotion/content checks do not deploy a production alert. MISP's private,
unpublished outbox path is independent of feed intake. See [community releases](COMMUNITY_RELEASES.md).

All background workers (`daemon`, `maintenance`, `slack-bot`, `bas-broker`)
run as security-isolated system units under dedicated unprivileged accounts
(`hecate-reader`, `hecate-writer`, `hecate-slack`, `hecate-bas`), configured via
`/etc/hecate/` and supervised by systemd with journal logging. Automated setup is
provided via `scripts/setup-services.sh`. Secrets, private run JSON, traces and
local databases remain outside public Git. See [services](SERVICES.md) and
[service isolation](SERVICE_ISOLATION.md). Restart services and reopen monitors
after updating their code or environment.

### Rejected Sigma proposals

A reviewer `reject` verdict excludes a proposal even when its explanation lacks a
verified source quote. Quote verification records evidence quality; it does not
control whether rejection is enforced. Exhausted generation retries cannot return
an invalid last candidate as an accepted rule. A rejected proposal is not accepted
through an automatic platform-label change; a corrected candidate must pass review.

Core filters proposals before returning/writing artifacts. Runner independently
checks returned proposals and rejected YAML already in the query directory before
replay, BAS, transpilation, deployment and lab queries. Discarded proposals and
native siblings are removed from that directory, with private evidence retained in
`.hecate/rejected-rules/`. Drafts list the discarded proposals and their reasons;
accepted-rule metrics exclude them. `revise` is also held back until a corrected candidate passes review. It remains
available as a diagnostic proposal, not an accepted or validated rule.
