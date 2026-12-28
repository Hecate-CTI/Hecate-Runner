# Multi-customer workspace and runtime playbook

Use one hardened Hecate runtime and a separate workspace per customer. Do not
share a single Public catalog estate across tenants, and do not auto-deploy
planning or activation-gated drafts into customer SIEMs.

## Model

| Layer | Shared? | Notes |
| --- | --- | --- |
| Core + Runner wheels under `/opt/hecate/runtime` | Yes | Built once from pinned commits via `scripts/prepare-service-runtime.sh` |
| Host / systemd units | **One host/VM per customer** | `setup-services.sh` installs fixed single-tenant units today (`hecate-runner-daemon`, `hecate-runner-maintenance`, `hecate-slack-bot`) |
| Workspace (`HECATE_WORKSPACE`) | **Per customer** | Own `knowledge/environment.md`, `.env`, hunts, queries, CTI queue |
| SIEM / LLM / Slack credentials | **Per customer** (per role env) | Put isolated role secrets in `/etc/hecate/{reader,writer,slack}.env` (`0640`) |

## Zero-AI on-premises deployment modes

Customers do **not** need to run LLMs or send raw logs off-premises to use Hecate:

| Mode | What runs on-prem | AI / LLM keys required? | Customer value |
| --- | --- | :---: | --- |
| **Option A — Hunt Pack Only** | Nothing persistent; load reviewed Sigma / native EQL rules and playbooks directly into the customer SIEM | **No** | Static, analyst-reviewed detection pack (`experimental` until baselined); zero new runtime surface |
| **Option B — On-Prem Ops VM (no AI)** | `hecate-runner-maintenance` (plus optional `hecate-slack-bot`) against a pinned workspace; keep `hecate-runner-daemon` disabled, set `HECATE_RUNNER_RESEARCH_ENABLED=false`, omit all LLM/`TAVILY_API_KEY` tokens, and keep `HECATE_RUNNER_SIEM_DRIFT_AUTO_RECONCILE=false` during pilot | **No** | Automated drift audit (`audit-siem`), fail-closed deploy gates, replay/backtest checks, versioned hunt packs, and optional Slack workflows with zero raw-log egress and zero AI spend |

Use Option A for customers who only want reviewed rule packs, and Option B for customers who want operational lifecycle management (auditing, gating, rollback, pack upgrades) without operating an autonomous AI intake daemon.

## Before rolling out to customers (required gates & boundaries)

Verify these prerequisites before deploying Hecate onto any customer environment:

1. **Isolate one host or VM per customer:**
   `scripts/install-isolated-services.py` and `scripts/update-service-runtime.py` manage a single fixed set of system accounts and systemd units (`hecate-runner-daemon`, `hecate-runner-maintenance`, `hecate-slack-bot`, and optionally `hecate-bas-broker`) bound to `/etc/hecate/{reader,writer,slack}.env`. Pass `--no-bas` to `setup-services.sh` / `install-isolated-services.py` on customer VMs without Docker or BAS (`update-service-runtime.py` automatically skips `hecate-bas-broker` when it is not installed). Deploy a separate VM/host per customer unless you parameterize systemd template units (`@<customer>`) and per-tenant `/etc/hecate/<customer>/` directories.
2. **Keep auto-reconcile disabled during customer pilots (`HECATE_RUNNER_SIEM_DRIFT_AUTO_RECONCILE=false`):**
   Live deploy and live reconcile (`deploy_queries_for_hunt`, `_deploy_native_queries`, Slack HITL, CLI `--live`, and `reconcile_hunt_queries`) fail closed on blocked/planning/unvalidated hunts via `assert_live_deploy_allowed`. Batch reconcile skips blocked hunts. Still keep `HECATE_RUNNER_SIEM_DEPLOY_DRY_RUN=true` and `HECATE_RUNNER_SIEM_DRIFT_AUTO_RECONCILE=false` in customer pilots until hunts are human-reviewed and promoted.
3. **Replace `knowledge/environment.md` with verified customer inventory:**
   `scripts/init-customer-workspace.sh --public ../Hecate-Public` copies `environment.md` only as a starting template. An analyst who knows the customer's estate must edit `knowledge/environment.md` to list only verified OSes, products, and telemetry sources before starting the daemon. Keep `HECATE_RUNNER_ESTATE_SCOPE_MODE=park_cti` so foreign vendor CVEs park at intake instead of consuming research/LLM budget.
4. **Prevent accidental public publishing or lab emulation:**
   - Set `HECATE_RUNNER_GITHUB_PUBLISHING_ENABLED=false` (or configure an explicit private customer repo and GitHub App; never point a customer node at `Hecate-Public`).
   - Set `HECATE_BAS_ENABLED=false` and `HECATE_ALLOW_UNSANDBOXED_EMULATION=0` unless the customer operates an explicit isolated emulation lab.
5. **Verify the customer's SIEM/EDR connector end-to-end:**
   - Wildcard SIEM sync/deploy/reconcile skips platforms without configured credentials (`#106`) rather than emitting errors, and `hecate-runner-daemon` (`hecate-reader`) skips inline live pushes cleanly.
   - Only Splunk enforces distinct `SPLUNK_READ_TOKEN` (`reader.env`) and `SPLUNK_WRITE_TOKEN` (`writer.env`) hard-fail checks in the installer today; for **Elastic Security**, use the starter templates under [`deploy/service-env/elastic/`](../deploy/service-env/elastic/) and assign **distinct** least-privilege `ELASTIC_API_KEY` values in `reader.env` (read + `view_index_metadata` only) and `writer.env` (Kibana `detection_rules` + read). The installer warns if both files share the same key. If the customer uses **Microsoft Sentinel, CrowdStrike, Rapid7, SentinelOne, or Elastic**, test live sync/deploy/undeploy and `lab_probe` against their tenant APIs before enabling live pushes.
6. **Tune CTI intake feeds & daily quotas:**
   Review `HECATE_RUNNER_CTI_MULTI_PROVIDERS`, `HECATE_RUNNER_MAX_DRAFTS_PER_DAY` (behavioral hunts), and `HECATE_RUNNER_MAX_INDICATOR_SWEEPS_PER_DAY` (hash/IOC sweeps; default 5). Indicator sweeps no longer consume the behavioral draft budget; when the sweep cap is hit, hash feeds are deferred so narrative CTI can still run. Optionally tune `HECATE_RUNNER_MIN_HOURS_BETWEEN_SWEEPS` separately from draft spacing.
7. **Lock down Slack RBAC and operator group access:**
   Configure dedicated customer Slack channels, `HECATE_RUNNER_SLACK_ALLOWED_USERS`, and `HECATE_RUNNER_SLACK_DEPLOY_USERS`. Run `newgrp hecate-data` (or re-login) after running `setup-services.sh` so operators can inspect service-owned artifacts.

## 1. Pin and stage a clean runtime

From reviewed, clean (`git status` empty) checkouts of `Hecate-Core` and `Hecate-Runner`:

```bash
# Record the exact commits you intend to ship
git -C ../Hecate-Core rev-parse HEAD
git -C . rev-parse HEAD

scripts/prepare-service-runtime.sh ../Hecate-Core /tmp/hecate-runtime-$(date -u +%Y%m%dT%H%M%SZ)
```

Keep both commit SHAs with the customer rollout ticket so every upgrade is pinned and reproducible (`release-manifest.json` records both commits and wheel hashes).

## 2. Create and scope the customer workspace

```bash
CUSTOMER=acme
WS="/var/lib/hecate/customers/${CUSTOMER}"

./scripts/init-customer-workspace.sh --workspace "${WS}" --public ../Hecate-Public
# REQUIRED: edit ${WS}/knowledge/environment.md so ONLY verified customer products,
# platforms, and telemetry sources are listed. Remove any lab-only technologies.
```

Starter `env` checklist for the customer workspace / role env files:

- Verified products / platforms in `knowledge/environment.md`
- Query provider settings (`HECATE_RUNNER_QUERY_PROVIDER`, SIEM endpoints/tokens)
- Estate scope mode: `HECATE_RUNNER_ESTATE_SCOPE_MODE=park_cti`
- Deploy safety posture: `HECATE_RUNNER_SIEM_DEPLOY_DRY_RUN=true` and `HECATE_RUNNER_SIEM_DRIFT_AUTO_RECONCILE=false`
  (live reconcile also refuses blocked/parked/unvalidated hunts)
- Safe publication & BAS posture: `HECATE_RUNNER_GITHUB_PUBLISHING_ENABLED=false` (unless configured for a private customer repo), `HECATE_BAS_ENABLED=false`
- Research depth: `HECATE_RUNNER_RESEARCH_DEPTH=basic` unless intentionally raised

Validate before enabling services (on a fresh operator or service `HOME`, download
the ATT&CK STIX bundle first or `doctor` will exit `1`):

```bash
HECATE_WORKSPACE="${WS}" hecate-agent attack update
HECATE_WORKSPACE="${WS}" hecate-runner doctor
# Confirm environment.md loads and foreign vendors are NOT treated as in-scope.
```

## 3. Install and configure isolated services on the customer host

Follow [Runner onboarding](ONBOARDING.md#setting-up-background-services-autonomous-node) to run `./scripts/setup-services.sh` pointing `--workspace` at `${WS}` (add `--no-bas` on VMs without Docker or BAS). For Elastic Security customers, copy starter role files from `deploy/service-env/elastic/{reader,writer,slack}.env.example` into `/etc/hecate/`.

```bash
# Example /etc/hecate/reader.env overrides (pilot-safe defaults)
HECATE_WORKSPACE=/var/lib/hecate/customers/acme
HECATE_BIN=/opt/hecate/runtime/venv/bin/hecate-agent
HECATE_RUNNER_SIEM_DEPLOY_DRY_RUN=true
HECATE_RUNNER_ESTATE_SCOPE_MODE=park_cti
HECATE_RUNNER_RESEARCH_DEPTH=basic
HECATE_RUNNER_GITHUB_PUBLISHING_ENABLED=false
HECATE_BAS_ENABLED=false
```

Ensure `/etc/hecate/writer.env` keeps `HECATE_RUNNER_SIEM_DRIFT_AUTO_RECONCILE=false` during initial onboarding (do not reuse shared lab tokens across customers). Never multiplex customer estates inside one workspace.

## 4. Deploy safety (fail closed)

Live SIEM/EDR pushes via `deploy_queries_for_hunt`, `_deploy_native_queries`, CLI `deploy-queries --live` / `reconcile-queries --live`, Slack HITL deploy, and maintenance auto-reconcile are refused (or skipped in batch) when the hunt is not deploy-safe:

- `publish_check: block`
- tags include `parked` or `activation-gate`
- `readiness: unvalidated`
- lifecycle `status` in `planning` / `suppressed` / `retired` / `deprecated`
- hunt markdown missing (cannot verify the above)

Dry-run deploy remains available for preview (`--dry-run` or `SIEM_DEPLOY_DRY_RUN=true`). Promote a hunt only after review, then live-deploy explicitly (`hecate-runner deploy-queries <HUNT-ID> --live` or Slack HITL).

## 5. Pilot checklist (before go-live)

1. Customer `knowledge/environment.md` reviewed and signed off by an analyst who knows that estate
2. `HECATE_WORKSPACE="${WS}" hecate-runner doctor` passes with zero errors
3. Dry-run draft cycle produces in-scope drafts only; foreign vendor alerts park at intake (`EstateScopeFilter`)
4. Live deploy of a `planning`, `parked`, or `publish_check: block` hunt is refused (`DeployBlockedError`)
5. Live SIEM connector (`sync-siem`, `deploy-queries --live`, `undeploy`) verified on one reviewed test hunt, with zero errors for unconfigured platforms. For **Elastic**, remember: `deploy-queries --live` creates Kibana rules `enabled: false` (`interval: 5m`, `from: now-6m`, `actions: 0`), so explicitly enable, tune schedule/lookback, and configure alert delivery. On **Elastic Basic** (the baseline pilot tier), only `.index` and `.server-log` Kibana connectors are enabled (`.slack`, `.webhook`, `.email`, `.jira`, and `.pagerduty` require Gold+; `.servicenow` requires Platinum), so route notifications through Hecate's Slack bot or signal polling instead of native Kibana connectors. Use `writer` or `slack-readonly` (not `reader`, which lacks `feature_siem.read`) for `sync-queries` / `audit-siem`.
6. Slack HITL deploy/approve/sweep returns promptly without timing out (async after `ack()`) and enforces `slack_deploy_users`
7. Rollback path documented and tested (`hecate-runner undeploy-queries <HUNT-ID> --live` + switching `/opt/hecate/runtime` back to the prior release directory or snapshot in `/var/backups/hecate-service-isolation/`)

## Related docs

- [SERVICE_ISOLATION.md](SERVICE_ISOLATION.md) — accounts, wheels, `/opt/hecate`
- [ELASTIC_PILOT_KIT.md](ELASTIC_PILOT_KIT.md) — Elastic Security Step 5 pilot kit (API-key JSONs, operational drills, go/hold scorecard)
- [ONBOARDING.md](ONBOARDING.md) — source setup, background services, and runtime updates
- [SERVICES.md](SERVICES.md) — unit topology and upgrade notes
