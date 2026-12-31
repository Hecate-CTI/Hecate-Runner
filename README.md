# Hecate-Runner

Hecate helps an analyst turn a threat report into questions they can test
against the logs they have. Runner calls [Hecate-Core](https://github.com/Hecate-CTI/Hecate-Core)
to build queries, records evidence and gaps, and coordinates review and optional execution.

**New here?** [Install and run the demo](#source-installation-and-offline-first-run),
then [build a hunt offline](docs/first-hunt/README.md). Both work without a
model, API keys, Docker or access to a security platform after installation.

## Choose a workflow

| Goal | Start here | What you get |
| --- | --- | --- |
| See the workflow | `hecate-runner demo` | A temporary planning draft using mock providers |
| Understand how fields affect a hunt | [First hunt](docs/first-hunt/README.md) | Two local ZIPs from one synthetic report and saved evidence |
| Work from a private report | [Extract behaviors](docs/BEHAVIOR-EXTRACTION.md), then [compose queries](docs/COMPILE-HUNTS.md) | Reviewable evidence and a ZIP using your telemetry description. Fresh private extraction requires a local model |
| Turn a public report into individual Elastic drafts | [Report hunts](docs/REPORT-HUNTS.md) | Queries, source quotes, optional synthetic tests, analyst decisions and a JSON export. Cloud calls may cost money |
| Try predefined profiles | [Profile packs](docs/GENERATE_PACK.md) | Selected reference content with predefined assumptions |
| Operate an existing hunt | [Sweeps](docs/ONBOARDING.md#existing-hunt-execution) | A staged query for a reviewed, active hunt |

A **hunt** asks whether a behavior occurred. A query match needs investigation.
A draft, a successful lab test, an approved hunt and a deployed alert are
different outcomes. See [the workflow and its limits](docs/FEATURES.md).

## Standalone Elastic pilot

Start with the [first engagement guide](docs/ELASTIC-PILOT.md) and select from
[19 read-only hunts](deploy/hunt-pilot/Index.md). The [operator guide](deploy/hunt-pilot/README.md)
covers access, verification, manual review and optional Linux scheduling.
The pilot runs independently of Core and model providers.

Build a distribution and checksum in a fresh directory with Python 3.11 or later.

```bash
python3 -IB scripts/build-elastic-pilot.py dist/elastic-pilot
```

## Repository responsibilities

| Repository or directory | Responsibility |
| --- | --- |
| Hecate-Core | Agents, research, Sigma generation/transpilation, query tooling, CLI and monitor |
| Hecate-Runner | Scheduling, intake, execution approvals, BAS providers, integrations and publishers |
| [Hecate-Public](https://github.com/Hecate-CTI/Hecate-Public) | Curated examples under `reference-manual/` and starter knowledge |
| Your private workspace | Enterprise knowledge, ignored credentials, findings, execution records and runtime state |
| [.github](https://github.com/Hecate-CTI/.github) | Organization documentation; optional to clone |

Sibling checkouts make source development convenient. Their physical location
does not select where hunts or knowledge are read. `HECATE_WORKSPACE` selects
that directory. Public can seed a private workspace; directories are not merged
automatically. See [onboarding](docs/ONBOARDING.md).

## Source installation and offline first run

Use Git, [uv](https://docs.astral.sh/uv/getting-started/installation/) and Bash
on Linux, macOS or WSL. The projects require Python 3.11.5 or later. This example
selects Python 3.13. Allow network access for cloning and dependency downloads.

```bash
mkdir hecate-dev
cd hecate-dev
export HECATE_DEV_ROOT="$PWD"
git clone https://github.com/Hecate-CTI/Hecate-Core.git
git clone https://github.com/Hecate-CTI/Hecate-Runner.git
cd Hecate-Runner
uv sync --locked --no-dev --python 3.13
source .venv/bin/activate
export HECATE_BIN="$VIRTUAL_ENV/bin/hecate-agent"
export HECATE_WORKSPACE="$HECATE_DEV_ROOT/workspace"
mkdir -p "$HECATE_WORKSPACE"
hecate-agent --version
hecate-runner demo
```

The demo should show a planning hunt, research and a Sigma rule. It uses
temporary files, so the private `workspace` you just created remains empty.
Leave the shell in `Hecate-Runner` for the [offline tutorial](docs/first-hunt/README.md).
For returning to a session, adding optional reference content or troubleshooting,
see [onboarding](docs/ONBOARDING.md).

Runner's lock expects Core at `../Hecate-Core`. The one Runner environment
installs both CLIs. You can skip cloning Public unless you want reference
material. See [dependency security](docs/DEPENDENCY_SECURITY.md).

## Configure only the features you need

Use [the settings template](.env.example) as a reference. Put only the
settings you need in `$HECATE_WORKSPACE/.env`. Keep it outside version control
and restrict access to its owner.

- Export `HECATE_WORKSPACE` before running either CLI. Both read that workspace's
  `.env`; an existing process environment wins, and a cwd `.env` is a local override.
- Isolated systemd services ignore the workspace `.env` and use `/etc/hecate/*.env`
  instead. After rotating `TAVILY_API_KEY`, run
  `sudo bash scripts/sync-tavily-to-services.sh`.
- Runner does not automatically create a `.env` symlink. A symlink is optional;
  it is not needed when the selected workspace is explicit.
- LLM settings use `HECATE_LLM_PROVIDER`, `HECATE_LLM_MODEL` and, where applicable,
  `HECATE_LLM_BASE_URL`. See [the complete stub file](.env.example).
- Feed selection uses `HECATE_RUNNER_CTI_PROVIDER` (`file`, `multi`, or a supported
  provider) and `HECATE_RUNNER_CTI_MULTI_PROVIDERS`. Inspect `hecate-runner sources list`.
- The default query provider is Splunk. The standalone demo selects its own
  mock clients. For tests outside the demo see [mock settings](docs/FEATURES.md#defaults-and-opt-ins).
- Publication is opt-in. Set an explicit `owner/repository`, App credentials and
  destination policy before enabling GitHub publishing. There is no default repo.

## Run existing hunts without generating new ones

Use a private workspace with a reviewed active hunt and verified telemetry.
Start with `hecate-agent hunt list`. The [sweep guide](docs/ONBOARDING.md#existing-hunt-execution)
separates staging from approval, which can execute a query. For browsing, see
[the curated examples](https://github.com/Hecate-CTI/Hecate-Public/tree/main/reference-manual).

Keep `HECATE_AUTO_HUNT_APPROVAL_REQUIRED=true` for analyst approval. The mock query
provider does not query your SIEM. Choose and configure a supported live backend
before treating execution results as operational findings. `sweep daemon` is the
continuous scheduler; `HECATE_AUTO_HUNT_EXECUTION_ENABLED` controls its opt-in.
Neither `sweep` nor catalog navigation requires running the CTI drafting daemon.
Optional finding triage, pivots and tuning may use models.

## Generate hunts from intelligence

Configure the model and optional search/feed credentials first:

```bash
hecate-runner draft --file /path/to/intelligence.txt --dry-run
hecate-runner draft --file /path/to/intelligence.txt --title "Reviewed source report"
hecate-runner run
hecate-runner daemon --interval 60
```

`draft` takes positional text, `--file`, or stdin; a source report is supplied
with `--url`. `run` consumes configured intake and has no `--source` option.
Generation writes planning hunts to the selected workspace and consumes configured
quotas. A generated or synthetically matched rule is not a deployed detection.

## Validation and BAS

Synthetic replay evaluates rule logic against source-derived samples and optional
Atomic Red Team definitions. It executes no Atomic commands and does not measure
production false-positive rates. `HECATE_RUNNER_PURPLE_TEAM_ATOMIC_MODE` supports
`simulation` only.

Live unattended BAS is limited to compatible rules and reviewed pinned Linux lab
procedures. Keep `HECATE_BAS_FALLBACK_TO_MOCK=false` when a live request should
fail or skip instead of producing a synthetic probe. A local sensor/Sigma match,
a smoke check, a native query match and a correlated SIEM alert are distinct
outcomes. See [BAS automation and limits](docs/BAS_AUTOMATION.md).

`bas-check` executes configured procedures; it is not a read-only health command.
Lab setup and cloud/manual operations require their own allowlists and prerequisites.
Do not infer Windows/cloud validation from a working Linux lab.

## Services

| Command | Purpose |
| --- | --- |
| `hecate-runner daemon` | Resident intake and planning-hunt generation |
| `hecate-runner maintenance` | Independent publication retries, drift audits and reminders |
| `hecate-runner sweep daemon` | Scheduling and approval/execution of active hunts |
| `hecate-runner slack-bot` | Interactive Slack Socket Mode actions |
| `hecate-agent monitor` | Foreground terminal dashboard for the selected workspace |

Background workers can run as dedicated, security-isolated systemd services
(`hecate-runner-daemon`, `hecate-runner-maintenance`, `hecate-slack-bot`,
`hecate-bas-broker`) under unprivileged system accounts with separated credential
roles. Automated setup is provided via `./scripts/setup-services.sh`. See
[background services](docs/SERVICES.md) and [service isolation](docs/SERVICE_ISOLATION.md).

## Tests

Run from the Runner checkout with the environment active. Add the development tools first.

```bash
uv sync --locked --dev
python -m pytest tests/ -q --no-cov
ruff check src tests
```

Unit test suites run offline with isolated operator environments. External checks
require an explicit `-m network` selection and their documented test configuration.
Test fixture IDs such as `H-9999` must never reach Slack or external webhooks.

## Documentation

- [Build your first hunt with no model](docs/first-hunt/README.md)
- [Public report to analyst-reviewed pack](docs/REPORT-HUNTS.md)
- [Private evidence extraction](docs/BEHAVIOR-EXTRACTION.md) and [query composition](docs/COMPILE-HUNTS.md)

- [Onboarding and quickstart](docs/ONBOARDING.md)
- [Multi-customer rollout playbook](docs/MULTI_CUSTOMER_ROLLOUT.md)
- [Architecture](docs/ARCHITECTURE.md)
- [Background services](docs/SERVICES.md)
- [Service isolation architecture](docs/SERVICE_ISOLATION.md)
- [Feature boundaries](docs/FEATURES.md)
- [Operating and developer recipes](docs/HOW_TO.md)
- [BAS automation](docs/BAS_AUTOMATION.md)
- [Community release and public-review gates](docs/COMMUNITY_RELEASES.md)
- [Host protections](docs/HOST_HARDENING.md)

Original code and documentation use the MIT license. Imported intelligence and
catalog content may have different terms; see [LICENSES.md](LICENSES.md).
