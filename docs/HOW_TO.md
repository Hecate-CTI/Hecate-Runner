# Runner operating and developer recipes

Use the installed CLIs in the same environment and export an absolute
`HECATE_WORKSPACE`. Start with [onboarding](ONBOARDING.md) for the shared source
installation and private-workspace model. Never overwrite an existing `.env`
when copying examples.

## Choose a starting point

- [Offline walkthrough](first-hunt/README.md) for a real query and a coverage gap.
- [Behavior extraction](BEHAVIOR-EXTRACTION.md) and [composition](COMPILE-HUNTS.md) for a private review ZIP.
- [Report hunts](REPORT-HUNTS.md) for the public-report workflow, lab tests, review and export.

## Existing-hunt execution

Use the [staging walkthrough](ONBOARDING.md#existing-hunt-execution) in a
test workspace first. Runner defaults to Splunk. In an operational workspace,
verify the selected provider, approved active hunt, credentials, scope and
field mappings. Check `hecate-runner sweep pending` before any decision.
`hecate-runner sweep approve "SWEEP-ID"` can execute a staged query.
Use `hecate-runner sweep reject "SWEEP-ID"` to discard it. Substitute the
actual pending ID.

Continuous scheduling uses `sweep daemon`
and the `HECATE_AUTO_HUNT_*` settings. Count-first gates and fetch ceilings apply.
Consecutive zero-hit clean sweeps for the same hunt, target, and query file are
recorded in the sweep store and watermark without repeatedly rewriting the hunt
document. The first clean result, hits, and errors still update the document.
This workflow does not run CTI-to-hunt generation. Optional finding analysis,
pivots and tuning may call models.

## Supply intelligence and draft

```bash
hecate-runner draft --file /path/to/intelligence.txt --dry-run
hecate-runner draft --file /path/to/intelligence.txt --title "Primary report"
```

`draft` also accepts positional text or stdin. Use `--url` for primary report
retrieval. Generation consumes configured model/search resources and draft/research
quotas. To process files, set `HECATE_RUNNER_CTI_PROVIDER=file`, create
`cti_queue/` in the selected workspace and add a `.txt` source, then run
`hecate-runner run`. Provider selection is configuration, not a `run --source` flag.
For supported feeds, inspect `hecate-runner sources list` and configure only those
with the necessary credentials. `sources check` makes connectivity checks without
advancing intake cursors. Use `daemon --interval 60` for continuous intake.

New drafts require a source-claim review before promotion or live deployment.
Inspect the hunt and its cited primary sources, checking that the passages support
the claims rather than merely containing matching words. Then record the review
against the exact hunt content:

```bash
hecate-runner source-review H-0001
hecate-runner source-review H-0001 --approve --digest "DIGEST" --reviewer "NAME"
```

Replace `DIGEST` and `NAME` with the reviewed digest and reviewer identity.
The first command prints the digest without approving anything. Any subsequent
change to the hunt invalidates the attestation and requires another review. A
source review does not replace publication, telemetry, or deployment checks.

## Detection conversion

`hecate-agent hunt promote --hunt H-0001 --output sigma` exports hunt content;
`--output spl` or `--output kql` exports a snippet. For native Sigma conversion,
use `hecate_agent.api.transpile_sigma_rule` with real target IDs such as
`splunk_spl` and `sentinel_kql`. There is no `hecate-agent sigma convert` command.
Backend registration is in Core's `core/sigma_transpiler.py`; query-provider and
deployment support are separate concerns.

Core caches successful exact YAML/target conversions in-process and revalidates
results on use. Changed YAML requires conversion; missing or altered native
artifacts are repaired from the canonical rule. Restart after backend package
changes; `SigmaTranspiler.clear_cache()` invalidates caches for deliberate changes
inside an already running process.

## Synthetic replay and BAS

Replay uses source-derived samples and synthetic Atomic definitions. It executes
no Atomic commands and cannot verify a real alert. Only `simulation` is accepted
for `HECATE_RUNNER_PURPLE_TEAM_ATOMIC_MODE`.

For live lab execution, follow [BAS automation](BAS_AUTOMATION.md) and
[host protections](HOST_HARDENING.md), configure allowlists and independent sensors,
and keep `HECATE_BAS_FALLBACK_TO_MOCK=false` when requiring live execution. The
unattended path supports the pinned Linux catalog; Windows/cloud need separate
manual prerequisites and are not established by a Linux sensor check.

```bash
# Executes a reviewed command in the configured isolated lab, not a health check
hecate-runner bas-detonate T1033 --provider caldera --host hecate-bas-lab --platform linux --env lab
# Requires an actual hunt rule; writes verification metadata only when requested
hecate-runner bas-verify H-0001 --provider caldera --host hecate-bas-lab --env lab --write-back
```

The host above is an example lab identity; it must match your allowlisted target.
`bas-check` also executes configured lab procedures. Use the deployment isolation
script and authenticated catalog/agent inspection for read-only readiness checks.
A query match is not fired-alert proof. Smoke checks and mock results never receive
technique-validation credit. See the BAS guide for Splunk and Elastic correlation
requirements.

## Elastic Security

Elastic support covers three separate operations: running EQL hunt queries against
Elasticsearch, deploying EQL detection rules to Kibana, and forwarding lab
telemetry to check whether a deployed rule fired. Configure the private workspace
or the appropriate isolated service environment; never commit credentials:

```dotenv
HECATE_RUNNER_QUERY_PROVIDER=elastic
ELASTIC_URL=https://elasticsearch.example:9200
KIBANA_URL=https://kibana.example:5601
ELASTIC_API_KEY=<api-key>
ELASTIC_INDEX=logs-endpoint-*
ELASTIC_INGEST_INDEX=hecate-bas-lab
ELASTIC_SYNTHETIC_INDEX=hecate-synthetic
ELASTIC_TIMESTAMP_FIELD=@timestamp
```

The search index must cover the intended telemetry. Use dedicated concrete lab
indices for forwarded events and give the API key only the access needed for the
chosen operations. A rule used for BAS must also search the lab ingest index;
otherwise forwarding succeeds but the rule cannot see the events. TLS verification
is enabled by default; configure `ELASTIC_VERIFY_SSL` for the BAS forwarding and
Kibana deployment paths according to the lab's TLS setup. See
[BAS Elastic requirements](BAS_AUTOMATION.md#elastic-security) for proof limits.

For an existing hunt with a matching Sigma rule and same-stem `.eql` companion,
the following explicitly executes a configured lab procedure and asks Elastic
for SIEM evidence:

```bash
hecate-runner bas-verify H-0001 --provider caldera --host hecate-bas-lab --env lab --siem --siem-target elastic --no-write-back
```

The host and hunt are examples and must be configured and authorized in the lab.
Use `bas-synthesize --help` for the separate synthetic replay/forwarding path.

## Services

Foreground processes can run independently in shells using the same environment:

| Command | Responsibility |
| --- | --- |
| `hecate-runner daemon` | CTI intake and planning-hunt generation |
| `hecate-runner maintenance` | Publication retries, drift audits and alert reminders |
| `hecate-runner sweep daemon` | Active-hunt sweep scheduling and execution policy |
| `hecate-runner slack-bot` | Slack Socket Mode interactions |
| `hecate-agent monitor` | Interactive terminal dashboard |

Hecate background workers can run as dedicated, security-isolated systemd services.
They read `/etc/hecate/*.env`, not the workspace `.env`. For roles, credentials,
Tavily rotation (`scripts/sync-tavily-to-services.sh`), and operations, see
[`docs/SERVICES.md`](SERVICES.md).

### Quickstart Setup

Run the guided setup script from `Hecate-Runner`:

```bash
./scripts/setup-services.sh
```

This installs and starts the isolated system units:
* `hecate-runner-daemon.service` (CTI intake, hunt generation, continuous Purple Team replay)
* `hecate-runner-maintenance.service` (queue maintenance, retries, artifact retention)
* `hecate-slack-bot.service` (Slack bot notifications and approvals)
* `hecate-bas-broker.service` (isolated Docker socket broker for BAS simulation)

To inspect service health and live logs:

```bash
systemctl status hecate-runner-daemon.service hecate-runner-maintenance.service hecate-slack-bot.service hecate-bas-broker.service
journalctl -u hecate-runner-daemon.service -f
```

## Slack and publication

Incoming notifications need a bot token or webhook. Interactive actions additionally
need a Socket Mode App token and the configured application permissions/events.
Use the feature stubs and `HECATE_RUNNER_SLACK_CHANNEL_*` destinations in
[.env.example](../.env.example); no hardcoded fallback channel is assumed.

Generation completion and synthetic replay cards do not claim that a rule was
published or validated live. Test notification commands send real Slack messages;
run them only when deliberately checking that integration.

GitHub publication requires `HECATE_RUNNER_GITHUB_PUBLISHING_REPOSITORY=owner/repo`,
App installation credentials and the destination's promotion policy. Public
snapshots need privacy/redistribution approval for the exact byte snapshot before
upload. Changing the destination invalidates approval; use a new outbox when
switching from private to public exports. See [community releases](COMMUNITY_RELEASES.md).
MISP publication is independent, opt-in, organization-only and unpublished;
`to_ids=false` is retained pending review.

## SIEM queries, deployment and drift

The mock query provider requires `HECATE_RUNNER_ALLOW_MOCK=true` in a test environment. Native execution
providers include Splunk, Sentinel, Elastic and CrowdStrike LogScale; use the
backend's credential stubs. Conversion/deployment also cover targets that are
not native execution providers.

`HECATE_RUNNER_SIEM_DEPLOY_ENABLED` and `HECATE_RUNNER_SIEM_DEPLOY_DRY_RUN` control
saved-query deployment independently. Dry-run validates a payload without writing.
An explicitly live operation with missing credentials returns an error rather
than silently simulating. Live Splunk operations require an explicit
`SPLUNK_HOST` or `SPLUNK_URL`. Creating a saved search does not enable a scheduled
alert or prove that it fired.

Maintenance runs configured drift audits and queued reminders. Use
`HECATE_RUNNER_SIEM_DRIFT_AUDIT_INTERVAL_SEC=0` to disable periodic audits;
`HECATE_RUNNER_SIEM_DRIFT_ALERT_REMINDER_SEC` controls repeated reminders. Update
settings and restart maintenance for long-running deployments. Treat mock/dry-run
state separately from an authenticated live drift comparison.

## Development and offline checks

Implement feed providers against [CTIProvider](../src/hecate_runner/cti/base.py),
register their configuration/factory wiring and add fixture-driven tests. Native
Sigma targets belong in Core, with matching conversion and validation coverage;
Runner's queries, deployment and publication must preserve target identity.

```bash
# From Hecate-Runner with its environment active
uv sync --locked --dev
python -m pytest tests/ -q
```

Default suites block live dotenv files and unmocked network I/O. Use temporary
`.env` fixtures and mock transports; do not remove the guard to make a test pass.
External-service checks require explicit `-m network` and test-specific credentials.
Core's [gold evaluation guide](https://github.com/Hecate-CTI/Hecate-Core/blob/main/evals/README.md)
describes deterministic scoring and model-assisted scratch-workspace replay.

## Recipe 10: LLM Metrics & Token Estimation

Track LLM resource consumption, stage latencies, and token allocations across pipeline cycles:

```bash
# Show 7-day token usage breakdown
hecate-runner metrics --days 7

# Export raw JSON metrics with sample counts and maximums
hecate-runner metrics --days 7 --json
```

- **Request Tracking:** Logs full-request prompt and completion usage after each LLM call. The reported largest prompt is the maximum across individual requests, not a cumulative sum.
- **Pre-Run Payload Estimates:** The runner logs pre-run payload character counts and token estimates for recognized model tokenizers prior to dispatching prompts.

Primary-source extraction re-fetches the report before looking up cached replies.
The cache key includes the source URL and content, extractor version, prompts,
and model settings. Cached replies are checked against the source again; malformed,
ungrounded, or failed responses are not reused. The workspace stores up to 512
entries in `.hecate/source_evidence.db`, with a default maximum age of 24 hours.
Set `HECATE_RUNNER_SOURCE_EVIDENCE_CACHE_ENABLED=false` to disable reuse, or adjust
`HECATE_RUNNER_SOURCE_EVIDENCE_CACHE_TTL_SEC` (`0` also disables it).

Extraction, recovery attempts, and indicator classification share
`HECATE_RUNNER_SOURCE_EVIDENCE_MAX_CALLS` (default `16`) and
`HECATE_RUNNER_SOURCE_EVIDENCE_MAX_TOKENS` (default `256000`). The token limit
reserves conservative UTF-8 prompt bytes and capped output allowances; these
reservations are separate from provider-reported or billed tokens. Failed calls
consume their reservation, and cache hits spend no model budget. Original source
chunks run before recovery attempts. On budget exhaustion, verified artifacts are
retained and diagnostics flag incomplete coverage or unclassified indicators.

In `logs/stage_metrics.jsonl`, the `source_evidence` stage's `details` field records
per-chunk/classification duration, retry depth, cache status, reported input/output
tokens, and budget status. Cache hits do not repeat the original token usage or
cost. The existing `HECATE_RUNNER_LLM_TIMEOUT_SEC` remains the shared hard deadline
for fetching, extraction, and classification. Research, hypothesis and Sigma
generation also run in separate worker processes under their stage deadlines. A
timeout or Python cancellation kills the worker process group on POSIX, closing
provider connections and preventing late writes. Completed files written before
cancellation remain for inspection; cancellation does not undo remote API charges.
Explicit nonpositive stage timeouts disable the deadline.

### Catalog indexing

Core maintains a disposable `.hecate/catalog.sqlite3` beside the workspace's
`hunts/`, `research/`, and `sessions/` directories. Runner's source-link/CVE
deduplication, research listing/reuse, and similarity corpus loading share this
index. It is built automatically; update Core and Runner together to use the
indexed intake path. Older Core versions retain the original source-file scan.

Readers still discover files and check size, inode, nanosecond modification and
change timestamps on each lookup. Only new or changed files are read; a content
hash avoids reparsing touched files whose contents did not change. Added, renamed,
deleted, and manually edited files are reflected without a cache TTL. Research
selection keeps its existing age, topic, and technique rules. Source deduplication
keeps literal URL matching and the 72-hour CVE window.

Similarity search reuses unchanged parsed hunt and session components. A metadata
or results-only edit updates returned metadata without refitting TF-IDF when the
searchable text is identical. Changes to searchable text or document membership
still refit TF-IDF to preserve vocabulary, IDF weights, and ranking behavior.
The fitted matrices are held in process memory for up to 16 workspaces; a fresh
process rebuilds its matrix from the persisted parsed corpus.

The index is a cache, not hunt or research history. If it is unavailable or cannot
be written, readers use the current source files. Damaged cached payloads are
rebuilt, and malformed source files never retain an older cached interpretation.
It is safe to remove the cache database while readers are stopped; the next
lookup rebuilds it. This is separate from the source-extraction cache and requires
no model calls or scheduled maintenance service.

## Label data public or private

Every input is private unless a person labels it public. That includes feed
items, Slack requests and queue files. Core's
[data rules](https://github.com/Hecate-CTI/Hecate-Core/blob/main/docs/CONFIGURATION.md#data-rules)
say what each label allows.

```bash
hecate-runner draft --file report.txt --public-by "Dana"          # one report
hecate-runner label cti_queue/next.txt --public-by "Dana"         # a queued file
hecate-runner label H-0012 --public-by "Dana"                     # a finished hunt
```

- A queue label covers exactly the text you labelled. Changing the file removes it.
- A private item uses the local model set in `HECATE_LOCAL_LLM_MODEL`. It is not
  enriched, its link is not opened, and nothing about it goes to Slack, GitHub or MISP.
- If the local model fails, no hunt is written, the item stays queued and its quota is returned.
- A public item becomes private once an unlabelled past hunt or unlabelled research
  joins it, and restricted once results from your SIEM or lab do.
- A public item is drafted without `knowledge/environment.md`, which describes the
  client's systems. Check its hunts against your own fields and log sources.
- Each hunt shows its label and where it was generated (`data_label`, `generated_with`
  and `generation_models` in the frontmatter, and the **Data** line).
- Hunts written before labels existed are private. Label them to publish them.
