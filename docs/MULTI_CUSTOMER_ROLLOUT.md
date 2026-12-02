# Multi-customer workspace and runtime playbook

Use one hardened Hecate runtime and a separate workspace per customer. Do not
share a single Public catalog estate across tenants, and do not auto-deploy
planning or activation-gated drafts into customer SIEMs.

## Model

| Layer | Shared? | Notes |
| --- | --- | --- |
| Core + Runner wheels under `/opt/hecate/runtime` | Yes | Built once from pinned commits via `scripts/prepare-service-runtime.sh` |
| System accounts / systemd units | Yes | Same reader/writer/slack roles; point each instance at a workspace |
| Workspace (`HECATE_WORKSPACE`) | **Per customer** | Own `knowledge/environment.md`, `.env`, hunts, queries, CTI queue |
| SIEM / LLM / Slack credentials | **Per customer** (or per role env) | Prefer `/etc/hecate/<customer>/` role env files over a shared workspace `.env` |

## 1. Pin a runtime

From reviewed clean checkouts:

```bash
# Record the exact commits you intend to ship
git -C ../Hecate-Core rev-parse HEAD
git -C . rev-parse HEAD

scripts/prepare-service-runtime.sh ../Hecate-Core /tmp/hecate-runtime-$(date -u +%Y%m%dT%H%M%SZ)
# Install/stage into /opt/hecate as documented in SERVICE_ISOLATION.md
```

Keep `HECATE_CORE_REF` / `HECATE_RUNNER_REF` (or an equivalent change record) with
the customer rollout ticket so upgrades are intentional.

## 2. Create a customer workspace

```bash
CUSTOMER=acme
WS="/var/lib/hecate/customers/${CUSTOMER}"

./scripts/init-customer-workspace.sh --workspace "${WS}" --public ../Hecate-Public
# Edit knowledge/environment.md: verified assets, OS/platform, telemetry only.
```

Required customer-local facts:

- Verified products / platforms in `knowledge/environment.md`
- Query provider settings (`HECATE_RUNNER_QUERY_PROVIDER`, SIEM endpoints/tokens)
- Estate scope mode (`HECATE_RUNNER_ESTATE_SCOPE_MODE=park_cti` recommended)
- Deploy posture: keep `HECATE_RUNNER_SIEM_DEPLOY_DRY_RUN=true` until HITL go-live
- Keep `HECATE_RUNNER_SIEM_DRIFT_AUTO_RECONCILE=false` until you want autonomous
  SIEM pushes; live reconcile still refuses blocked/parked/unvalidated hunts
- Research depth: `HECATE_RUNNER_RESEARCH_DEPTH=basic` unless intentionally raised

Validate before enabling the daemon:

```bash
HECATE_WORKSPACE="${WS}" hecate-runner doctor
# Confirm environment.md parse / estate filter loads without treating foreign vendors as in-scope.
```

## 3. Wire services to that workspace

Point the instance at the customer workspace only:

```bash
# Example reader.env fragment
HECATE_WORKSPACE=/var/lib/hecate/customers/acme
HECATE_BIN=/opt/hecate/runtime/venv/bin/hecate-agent
HECATE_RUNNER_SIEM_DEPLOY_DRY_RUN=true
HECATE_RUNNER_ESTATE_SCOPE_MODE=park_cti
HECATE_RUNNER_RESEARCH_DEPTH=basic
```

One daemon process → one workspace. For a second customer, run a second unit
(or host) with a different `HECATE_WORKSPACE` and credential set. Do not multiplex
customer estates inside one workspace.

## 4. Deploy safety (fail closed)

Live SIEM/EDR pushes are refused when the hunt is not deploy-safe:

- `publish_check: block`
- tags include `parked` or `activation-gate`
- `readiness: unvalidated`
- lifecycle `status` in `planning` / `suppressed` / `retired` / `deprecated`
- hunt markdown missing (cannot verify the above)

Dry-run deploy remains available for preview. Promote a hunt only after review,
then live-deploy explicitly (`hecate-runner deploy-queries --live` or Slack HITL
with dry-run disabled).

## 5. Pilot checklist (before “all customers”)

1. Customer `environment.md` reviewed by an analyst who knows that estate
2. Dry-run draft cycle produces in-scope drafts only; foreign products park
3. Live deploy of a blocked/parked hunt is refused
4. Slack HITL deploy/sweep returns without wedging the bot (async after `ack`)
5. Rollback path: undeploy + prior runtime symlink known

## Related docs

- [SERVICE_ISOLATION.md](SERVICE_ISOLATION.md) — accounts, wheels, `/opt/hecate`
- [ONBOARDING.md](ONBOARDING.md) — first workspace and service installer
- [SERVICES.md](SERVICES.md) — unit topology and upgrade notes
