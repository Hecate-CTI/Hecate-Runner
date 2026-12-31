# Runner onboarding

Core provides the engine, Runner coordinates workflows, and the selected workspace
supplies knowledge and stores results.

## Choose your path

| Start with | Requirements |
| --- | --- |
| [Offline tutorial](first-hunt/README.md) | Core and Runner installed below |
| [Private report](COMPILE-HUNTS.md) | Local model for fresh evidence, plus a telemetry description |
| [Public report](REPORT-HUNTS.md) | Public input confirmation, model configuration and analyst review |
| [Existing hunts](#existing-hunt-execution) | Reviewed active content and a query provider |
| [Background services](#setting-up-background-services-autonomous-node) | Linux service installation and role-specific configuration |
| [Customer rollout](MULTI_CUSTOMER_ROLLOUT.md) | Private workspaces and operational approvals |

## Install once into a shared environment

Use Git, [uv](https://docs.astral.sh/uv/getting-started/installation/) and
Bash on Linux, macOS or WSL. Python 3.11.5 is the minimum. The example uses
3.13, which uv can install. Start in a directory where you can create
`hecate-dev`. The initial install downloads dependencies.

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

Look for a planning draft and a research ID. The temporary demo uses mock
clients and leaves no hunt behind. Use [the offline exercise](first-hunt/README.md)
to inspect generated files. Stay in `Hecate-Runner` for the examples.

### Return to the workspace

In a new Bash shell, start inside the existing `hecate-dev` directory.

```bash
export HECATE_DEV_ROOT="$PWD"
cd Hecate-Runner
source .venv/bin/activate
export HECATE_BIN="$VIRTUAL_ENV/bin/hecate-agent"
export HECATE_WORKSPACE="$HECATE_DEV_ROOT/workspace"
command -v hecate-agent hecate-runner
hecate-agent hunt list
```

Both commands should resolve under `Hecate-Runner/.venv/bin`. The first hunt
list can be empty. Use a private directory for each organization. Changing
directories does not change an explicit workspace selection.

### Browse optional reference material

From `Hecate-Runner`, clone Public once for the example library or the
starter knowledge used in the service instructions below.

```bash
git clone https://github.com/Hecate-CTI/Hecate-Public.git "$HECATE_DEV_ROOT/Hecate-Public"
ref="$HECATE_DEV_ROOT/Hecate-Public/reference-manual"
HECATE_WORKSPACE="$ref" hecate-agent hunt list
HECATE_WORKSPACE="$ref" hecate-agent context --hunt H-0097 --format json
```

The override lasts one command. These examples are manually curated. The
top-level Public hunt directory is intentionally empty. Keep credentials
and new drafts in your private workspace.

### First-run troubleshooting

| Symptom | What to check |
| --- | --- |
| uv cannot find hecate-agent | Runner resolves `../Hecate-Core`. Check spelling, capitalization and sibling placement |
| A command is missing | Reactivate Runner's environment and run `uv sync --locked --no-dev` from Runner |
| `No hunts found` | Inspect `echo "$HECATE_WORKSPACE"` and check for `hunts/` inside that directory |
| Report commands are disabled | Read [report hunts](REPORT-HUNTS.md) before enabling cloud processing |
| Private extraction stops | Verify `HECATE_LOCAL_LLM_MODEL` and the local endpoint. For a model-free exercise use the [offline tutorial](first-hunt/README.md) |
| A ZIP already exists | Give each build a new path. Keep outputs outside the report directory |

## Workspace and secrets

Export an absolute `HECATE_WORKSPACE` before launching either application. For
interactive CLI use, both read that workspace's `.env`; existing environment
values win and a cwd `.env` is an override. No symlink is created automatically.
Copy `.env.example` only when `.env` does not exist, protect credentials with
owner-only permissions, and do not source dotenv files as shell scripts.

Isolated systemd services do **not** load the workspace `.env`
(`PYTHON_DOTENV_DISABLED=1`). Put service credentials in `/etc/hecate/*.env` and
restart the affected units after changes. For `TAVILY_API_KEY` rotation:

```bash
sudo bash scripts/sync-tavily-to-services.sh
```

For a private workspace, use
`scripts/init-customer-workspace.sh --workspace /absolute/path --public ../Hecate-Public`.
The helper creates directories and copies an environment-profile template; it
does not copy hunts, queries, secrets, or operational state. Import only reviewed
catalog artifacts through your team's content process. Complete
`knowledge/environment.md` with verified telemetry and adapt
`knowledge/hunting-knowledge.md` to local practice. Keep logs, `.hecate/`, private
findings and evidence there; bundled reference data does not establish coverage.

## Choose a workflow

### Offline evaluation

Run `hecate-runner demo` for the isolated fixture workflow or `hecate-agent hunt list`
to browse the selected catalog. `hecate-runner doctor` checks configuration and
can report missing optional capabilities; it is not a live execution test.

### Existing-hunt execution

In an isolated test workspace, select a reviewed active hunt. Substitute its ID
below. These settings are for a local rehearsal only. For a first run, use the
standalone demo above. It needs no settings or credentials.

```bash
export HECATE_BAS_ENABLED=false
export HECATE_RUNNER_ALLOW_MOCK=true
export HECATE_RUNNER_QUERY_PROVIDER=mock
export HECATE_AUTO_HUNT_APPROVAL_REQUIRED=true
hecate-agent context --hunt H-0001 --format json
hecate-runner sweep stage --hunt-id H-0001 --days 1
hecate-runner sweep pending
```

In an authorized session, `hecate-runner sweep approve "SWEEP-ID"` executes
the staged sweep with the configured backend. Substitute the actual pending ID.
Use `sweep reject` to discard it. Close the test shell before configuring live
credentials. Review access, fields and scope separately for a live backend.

Approval uses the count-first gate and configured fetch limits. Continuous
scheduling uses `sweep daemon` and `HECATE_AUTO_HUNT_*`. It does not need CTI polling
or new hunts; optional analysis, pivots and tuning may use models.

### Model-assisted generation

Configure `HECATE_LLM_PROVIDER`, `HECATE_LLM_MODEL` and the relevant endpoint/key.
Web search has separate configuration; see [.env.example](../.env.example).

```bash
hecate-runner draft --file /path/to/intelligence.txt --dry-run
hecate-runner draft --file /path/to/intelligence.txt
```

`--url` supplies the primary report and `--title` the research topic. For queued
intake, select `HECATE_RUNNER_CTI_PROVIDER=file`, place a `.txt` item in
`<workspace>/cti_queue/`, and run `hecate-runner run`. Use `sources` commands for
supported feeds; `daemon` processes configured intake continuously under quotas.

## Setting up background services (Autonomous Node)

**Optional operator setup.** Stop here if you only want local drafting,
the offline tutorial or a manual review. These instructions change a Linux
host. Read [the service guide](SERVICES.md) first.


For a full host deployment, Hecate runs as hardened Linux systemd services. This
path requires systemd, sudo access, a working Docker socket (the restricted BAS
broker is installed with the service set), and the shared Core/Runner runtime.
Provider credentials, Slack setup, SIEM permissions, and an isolated BAS lab are
separate prerequisites; starting services does not configure those integrations.

### Core service architecture

| Service Unit | Status | Purpose | Dedicated Account | Config File |
| :--- | :---: | :--- | :--- | :--- |
| **`hecate-runner-daemon`** | **Required** | Perpetual CTI intake, hypothesis drafting, active hunt sweeps, and continuous Purple Team verification | `hecate-reader` | `/etc/hecate/reader.env` |
| **`hecate-runner-maintenance`** | **Required** | SIEM query drift auditing/auto-reconciliation, GitHub PR & MISP outbox publishing, queue maintenance | `hecate-writer` | `/etc/hecate/writer.env` |
| **`hecate-slack-bot`** | **Recommended** | Interactive Socket Mode bot, slash commands (`/hecate status`, `/hecate hunt`), and multi-channel alerting | `hecate-slack` | `/etc/hecate/slack.env` |
| **`hecate-bas-broker`** | **Optional** | Restricted Unix socket broker (`/run/hecate-bas/broker.sock`) for approved containerized BAS inspection and cleanup | `hecate-bas` | *Docker socket ACL scoped to broker account* |

### Step 1: Prepare the workspace and role credentials

Clone Public as described above for its starter knowledge, then create a private workspace from the Runner checkout.

```bash
cd "$HECATE_DEV_ROOT/Hecate-Runner"
export HECATE_WORKSPACE="$HECATE_DEV_ROOT/workspaces/acme"
./scripts/init-customer-workspace.sh --workspace "$HECATE_WORKSPACE" --public "$HECATE_DEV_ROOT/Hecate-Public"
```

The initializer creates directories and copies `knowledge/environment.md`; it
does not copy hunts, queries, credentials, or runtime state. Import only reviewed
catalog artifacts through your team's content process. Complete the environment
profile with verified products, telemetry sources, field mappings, retention,
and known gaps.

For interactive commands, copy the workspace `.env` template only if it does not
exist, then edit it and keep it private:

```bash
if [ ! -f "$HECATE_WORKSPACE/.env" ]; then install -m 0600 .env.example "$HECATE_WORKSPACE/.env"; fi
chmod 0600 "$HECATE_WORKSPACE/.env"
```

Systemd services ignore this file. Prepare their role files from the templates:

```bash
sudo install -d -m 0750 /etc/hecate
sudo install -m 0600 deploy/service-env/reader.env.example /etc/hecate/reader.env
sudo install -m 0600 deploy/service-env/writer.env.example /etc/hecate/writer.env
sudo install -m 0600 deploy/service-env/slack.env.example /etc/hecate/slack.env
sudoedit /etc/hecate/reader.env
sudoedit /etc/hecate/writer.env
sudoedit /etc/hecate/slack.env
```

The templates default to Splunk. Configure the chosen backend in each role that
uses it. Splunk requires `SPLUNK_HOST` and distinct read/write tokens. Elastic
requires `ELASTIC_URL`, `ELASTIC_API_KEY`, and `ELASTIC_INDEX`; add `KIBANA_URL`
and Kibana privileges for rule deployment or alert verification. Other provider
settings are in [`.env.example`](../.env.example). Slack Socket Mode requires
valid `SLACK_BOT_TOKEN` and `SLACK_APP_TOKEN` values for the bot service to stay up.

Put model/feed credentials in the role files that need them. Put GitHub and MISP
publishing credentials only in the writer role. Keep deployment dry-run enabled,
sweep approvals required, auto-reconcile disabled, public publishing disabled,
and unattended live BAS disabled until their integrations and approvals are ready.

### Step 2: Validate and install the services

Run the setup wrapper as your normal unprivileged account. It builds the isolated
runtime without root and invokes sudo only for host installation; do not prefix
the wrapper itself with `sudo`.

```bash
# 1. Validate inputs and paths without installing:
./scripts/setup-services.sh --check --core "$HECATE_DEV_ROOT/Hecate-Core" --workspace "$HECATE_WORKSPACE" --env-dir /etc/hecate

# 2. Run the guided installer with administrative privileges:
./scripts/setup-services.sh \
  --core "$HECATE_DEV_ROOT/Hecate-Core" \
  --workspace "$HECATE_WORKSPACE" \
  --env-dir /etc/hecate
```

The installer:
1. Provisions dedicated non-login system accounts (`hecate-reader`, `hecate-writer`, `hecate-slack`, and `hecate-bas`) and group `hecate-data`.
2. Compiles and locks the isolated runtime under `/opt/hecate/releases/<timestamp>-runtime` and creates the active symlink `/opt/hecate/runtime`.
3. Seeds role-separated credential files in `/etc/hecate/` with permissions `0640`.
4. Hardens and enables the systemd unit files with `NoNewPrivileges=yes`, `ProtectSystem=strict`, and private namespaces.

> [!NOTE]
> `setup-services.sh` adds your operator user to the `hecate-data` group so you can inspect worker-created hunt files and logs. Open a new login shell (or run `newgrp hecate-data`) before reading service-owned files under the workspace.

### Role file notes

Populate the required credentials in `/etc/hecate/` (permissions must be `0640` owned by `root:hecate-<role>`):

* **`/etc/hecate/reader.env` (`hecate-reader`):**
  Read-only ingestion keys. Contains `SPLUNK_READ_TOKEN`, `SPLUNK_HOST`, CTI feed API keys (e.g. `OTX_API_KEY`), research web search (`TAVILY_API_KEY`), and LLM configuration (`HECATE_LLM_PROVIDER`, `HECATE_LLM_MODEL`). Keep `HECATE_RUNNER_SIEM_DEPLOY_DRY_RUN=true` during initial onboarding until an analyst approves live query pushes.
  > [!CAUTION]
  > Never put publishing keys (`SPLUNK_WRITE_TOKEN`, GitHub App private keys, or Slack app tokens) into `reader.env`. Under `HECATE_STRICT_CREDENTIAL_ROLES=1`, `hecate-runner-daemon` skips inline live SIEM pushes cleanly and leaves live deployment/sync to `hecate-runner-maintenance`.

* **`/etc/hecate/writer.env` (`hecate-writer`):**
  Publishing and maintenance keys. Contains `SPLUNK_WRITE_TOKEN`, `SPLUNK_READ_TOKEN` (for SIEM drift audits), GitHub App credentials (`HECATE_RUNNER_GITHUB_APP_PRIVATE_KEY_PATH`), and MISP publishing keys. Unconfigured SIEM/EDR platforms are skipped automatically during wildcard drift audits and reconciliations. Only enable `HECATE_RUNNER_SIEM_DRIFT_AUTO_RECONCILE=true` once hunts in the workspace are reviewed for production deployment (for customer pilots, keep it `false` — see [Multi-customer rollout](MULTI_CUSTOMER_ROLLOUT.md)). Keep `TAVILY_API_KEY` in sync when writer-side helpers may search the web.

* **`/etc/hecate/slack.env` (`hecate-slack`):**
  Slack integration tokens (`SLACK_BOT_TOKEN`, `SLACK_APP_TOKEN`) and pinned channel IDs:
  - `SLACK_CHANNEL_THREAT_HUNTING`: Operational hunt sweep outcomes (single destination; e.g., `C0CCA3NLN0N`).
  - `SLACK_CHANNEL_HUNTS_EXEC`: Executive digests / PR notifications (not a duplicate of sweep posts).
  - `SLACK_CHANNEL_OPS_METRICS`: Daily consolidated operations pulse (e.g., `C0CC6PG0GAH`).

Starter templates are available in [`deploy/service-env/`](../deploy/service-env/).

### Step 3: Verify services and integrations

Start a new login session after installation, then verify the four units:

```bash
systemctl is-active hecate-runner-daemon.service hecate-runner-maintenance.service hecate-slack-bot.service hecate-bas-broker.service
systemctl --failed
HECATE_WORKSPACE="$HECATE_WORKSPACE" hecate-runner doctor
HECATE_WORKSPACE="$HECATE_WORKSPACE" hecate-runner sources check
HECATE_WORKSPACE="$HECATE_WORKSPACE" hecate-runner slack-test
```

`doctor` checks local configuration and dependencies; it does not prove live SIEM
connectivity. After adding reviewed query artifacts, use
`hecate-runner audit-siem --target <target-id> --live --no-reconcile` to compare
against the live backend without reconciling it (for example, `splunk_spl` or
`elastic_eql`). Inspect failures with `journalctl -u <unit> -n 100 --no-pager`.

`hecate-runner bas-check` executes approved procedures in the lab; it is not a
health check. Run it only after completing the BAS guide's allowlist, isolated
lab, sensor, approved-procedure, and cleanup requirements. To enable recurring
hunt execution, set `HECATE_AUTO_HUNT_EXECUTION_ENABLED=true`, keep approval
required, and review the active hunts. Active units alone do not prove that model,
feed, SIEM, Slack, publisher, or BAS credentials work.

### Step 4: Update services after code changes

Production background services execute from the standalone isolated runtime at `/opt/hecate/runtime`. When code changes are committed or pulled into `Hecate-Core` or `Hecate-Runner`, do **not** run `pip install` directly. Instead, build and apply an atomic runtime update:

```bash
# 1. Build a new runtime stage as your normal unprivileged user from clean checkouts:
scripts/prepare-service-runtime.sh ../Hecate-Core /tmp/hecate-runtime-stage

# 2. Apply the update atomically as root using the runtime's virtual environment:
sudo PYTHONDONTWRITEBYTECODE=1 /opt/hecate/runtime/venv/bin/python scripts/update-service-runtime.py --runtime-stage /tmp/hecate-runtime-stage

# 3. Clean up the temporary staging directory:
rm -rf /tmp/hecate-runtime-stage
```

> [!TIP]
> Passing `PYTHONDONTWRITEBYTECODE=1` avoids leaving `root`-owned `__pycache__` files in your source checkout. If `systemd` later prints a `daemon-reload` reminder after unrelated OS package updates (such as `snapd`), `sudo systemctl daemon-reload` clears the warning without restarting Hecate workers.

The update script gracefully drains running workers, swaps `/opt/hecate/runtime` atomically, runs runtime contract verification, and restarts the services. Automatic rollback snapshots are preserved in `/var/backups/hecate-service-isolation/`.

Runtime updates do **not** rewrite `/etc/hecate` secrets. After rotating keys in
the workspace `.env` (especially `TAVILY_API_KEY`), run
`sudo bash scripts/sync-tavily-to-services.sh` so daemon/maintenance pick them up.

For detailed architecture and systemd hardening details, see [Background Services](SERVICES.md) and [Service Isolation](SERVICE_ISOLATION.md).

## Validation, publishing and services

| Guide | Use it for |
| --- | --- |
| [BAS automation](BAS_AUTOMATION.md) | Pinned Linux procedures, sensors, cleanup and evidence limits; `bas-check` executes lab procedures |
| [Community releases](COMMUNITY_RELEASES.md) | Exact public-snapshot review, redistribution and separate release approval |
| [Background services](SERVICES.md) | Dedicated service accounts/units and `scripts/setup-services.sh` |
| [Multi-customer rollout](MULTI_CUSTOMER_ROLLOUT.md) | One runtime, per-customer workspaces; `scripts/init-customer-workspace.sh` |
| [Operating recipes](HOW_TO.md) | Commands and troubleshooting for feeds, execution, publication and monitoring |

`hecate-agent monitor` reads the selected workspace. Reopen it after code updates;
running processes do not reload edited source automatically.

## Contribute and verify

Run from Runner with its environment active. Core has a separate
[development setup](https://github.com/Hecate-CTI/Hecate-Core/blob/main/docs/INSTALL.md).

```bash
uv sync --locked --dev
python -m pytest tests/ -q
ruff check src tests
```

Default tests isolate operator dotenv files and reject unmocked external calls.
Live checks require `-m network` and test-specific configuration. Keep those guards
in place. Core guide edits also require `python scripts/sync_docs.py --check`.
