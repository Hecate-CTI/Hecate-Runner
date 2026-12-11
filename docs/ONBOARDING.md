# Runner onboarding

Core provides the engine, Runner coordinates workflows, and the selected workspace
supplies knowledge and stores results.

## Choose your path

| If you want to… | Start here | Credentials needed? |
| --- | --- | --- |
| Explore Hecate offline in 5 minutes | [Install once into a shared environment](#install-once-into-a-shared-environment) -> `hecate-runner demo` | None |
| Run catalog hunts or test `draft` from the CLI | [Workspace and secrets](#workspace-and-secrets) + [Existing-hunt execution](#existing-hunt-execution) | Optional LLM / SIEM |
| Run 24/7 isolated background workers on a host | [Setting up background services](#setting-up-background-services-autonomous-node) | Role envs in `/etc/hecate/` |
| Onboard or roll out to a customer | [Multi-customer rollout](MULTI_CUSTOMER_ROLLOUT.md) | Customer-isolated host + workspace |

For a concise inventory of the platform, see [Features and limits](FEATURES.md).

## Install once into a shared environment

Use Python 3.11.5+, Git, uv and Bash on Linux/macOS or WSL:

```bash
mkdir hecate-dev
cd hecate-dev
git clone https://github.com/Hecate-Org/Hecate-Core.git
git clone https://github.com/Hecate-Org/Hecate-Runner.git
git clone https://github.com/Hecate-Org/Hecate-Public.git
uv venv .venv
source .venv/bin/activate
uv pip install -e './Hecate-Core[all,dev]' -e './Hecate-Runner[dev]'
export HECATE_WORKSPACE="$PWD/Hecate-Public"
export HECATE_BIN="$PWD/.venv/bin/hecate-agent"
cd Hecate-Public
hecate-runner demo
hecate-agent hunt list
```

The demo uses temporary fixtures and needs no model, SIEM, Slack or BAS connection.
The organization `.github` repository is optional to clone. For a locked Runner
installation, see [dependency security](DEPENDENCY_SECURITY.md).

For subsequent Bash shells, save this as `hecate-dev/env.sh`:

```bash
# Source this file; executing it cannot update the parent shell.
HECATE_DEV_ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
source "$HECATE_DEV_ROOT/.venv/bin/activate"
export HECATE_WORKSPACE="$HECATE_DEV_ROOT/Hecate-Public"
export HECATE_BIN="$HECATE_DEV_ROOT/.venv/bin/hecate-agent"
```

Run `source /absolute/path/to/hecate-dev/env.sh` in a new shell. For enterprise
use, change the workspace export to your private workspace. Keep the same package
interpreter; `uv run --directory` may select a different project's environment.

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

Keep `HECATE_RUNNER_QUERY_PROVIDER=mock` for practice. For live queries, configure
a supported backend's endpoint and credentials. Keep
`HECATE_AUTO_HUNT_APPROVAL_REQUIRED=true` and use actual hunt and sweep IDs:

```bash
hecate-agent context --hunt H-0001 --format json
hecate-agent hunt update H-0001 --status active
hecate-runner sweep stage --hunt-id H-0001 --days 1
hecate-runner sweep pending
hecate-runner sweep approve "<SWEEP-ID>"
```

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

Create a separate private workspace from the Runner checkout:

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

From each source repository with the shared venv active:

```bash
python -m pytest tests/ -q
ruff check .
```

Default tests isolate operator dotenv files and reject unmocked external calls.
Live checks require `-m network` and test-specific configuration. Keep those guards
in place. Core guide edits also require `python scripts/sync_docs.py --check`.
