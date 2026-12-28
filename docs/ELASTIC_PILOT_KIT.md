# Elastic Security Bounded Pilot Kit (Step 5)

Reusable runbook, verified least-privilege API-key descriptors, operational
drills, and go/hold scorecard for a **single-tenant Elastic Security / Kibana**
deployment on a **Linux systemd VM without Docker or BAS** (`--no-bas`).

Keep scope deliberately small: **1 authorized tenant, 1 Kibana space, 1
telemetry source, 1 reviewed hunt** from the customer pack (e.g., `H-0033`).
All pack rules carry `status: experimental` until baselined against real tenant
telemetry.

---

## 1. Pre-pilot agreement (fill before install)

| Item | Pilot agreement |
| --- | --- |
| Customer / tenant / environment | `<customer-slug>` (`staging` / `pilot`) |
| Kibana space & target index pattern(s) | `space:<space-id>` / `<index-pattern>` |
| Pinned Hecate revisions | `Hecate-Core` `<sha>` + `Hecate-Runner` `<sha>` |
| Single pilot hunt & rule revision | `<H-0033>` / rule rev `<N>` |
| Telemetry source & required fields verified | `<dataset>` / `<fields via _field_caps>` |
| Observation window | `<e.g., 7 days>` |
| Acceptable alert volume / noise ceiling | `<e.g., <= X alerts/day>` |
| Acceptable ingestion delay | `<e.g., <= 5 min>` |
| Recovery time objective (RTO) | `<e.g., <= 30 min>` |
| Tenant operator / Hecate owner | `<name>` / `<name>` |

---

## 2. Least-privilege API keys (verified on Elastic/Kibana 8.17.4)

Templates live in [`deploy/service-env/elastic/api-keys/`](../deploy/service-env/elastic/api-keys/).
Replace `CUSTOMER_SLUG`, `space:default`, and index patterns before creating keys:

- **`reader.json` (`hecate-reader`):** Elasticsearch `read` + `view_index_metadata` only; zero Kibana or write privileges.
- **`writer.json` (`hecate-writer`):** Elasticsearch `read` + `view_index_metadata` + Kibana `feature_siem.all` on the target space; zero index write/delete privileges.
- **`slack-readonly.json` (`hecate-slack`):** Elasticsearch `read` + `view_index_metadata` + Kibana `feature_siem.read` on the target space. Swap to `feature_siem.all` only when enabling Slack HITL live deploys for `HECATE_RUNNER_SLACK_DEPLOY_USERS`.

Create each key with an admin session (not another API key, which restricts
non-empty role descriptors). Store the returned `encoded` value directly in
`/etc/hecate/{reader,writer,slack}.env` — never commit or log it.

```bash
# Example: create one key per role from edited copies (no short expiration on writer!)
curl -fsS -u "<admin-user>" -X POST "https://<elastic-host>:9200/_security/api_key" \
  -H "Content-Type: application/json" \
  -d @/secure/path/reader.json
```

> **Rotation gotcha:** Kibana executes scheduled Detection Engine rules using
> the API key that created or last updated the rule. Do **not** set a short
> automatic `expiration` on `writer.json` without overlapping rotation, or
> scheduled rules will stop running with HTTP 401 when the key expires.

Verified live permission matrix on Elastic/Kibana 8.17.4:

| Check | `reader` | `writer` | `slack-ro` |
| --- | :---: | :---: | :---: |
| `POST /<index>/_eql/search` | `200` | `200` | `200` |
| `GET /<index>/_field_caps` | `200` | `200` | `200` |
| `POST /<index>/_bulk` (write) | **`403`** | **`403`** | **`403`** |
| Unauthorized index isolation | **`404`** | **`404`** | **`404`** |
| `GET /api/detection_engine/rules/_find` | **`403`** | `200` | `200` |
| `GET /api/detection_engine/rules?rule_id=<id>` | **`403`** | `200` | `200` |
| `POST / DELETE /api/detection_engine/rules` | **`403`** | `200` | **`403`** |
| `POST /api/detection_engine/signals/search` | **`403`** | `200` | `200`\* |

\*Elasticsearch/Kibana 8.17.4 returns `404` (not `403`) on unauthorized indices to hide index names. During the `ae3630ce` key drill, `slack-ro` received HTTP `200` from `POST /api/detection_engine/signals/search` but returned empty hits (`[]`) for the `term` query on `rule_id` while the rule had fired; verify alert-read query scoping on the target tenant before relying on `slack-ro` for signal polling.

Verify `reader.env`, `writer.env`, and `slack.env` use **distinct** `ELASTIC_API_KEY`
values (the installer warns if `reader.env` and `writer.env` share a key).

---

## 3. Clean VM install (`--no-bas`, pilot-safe defaults)

```bash
# 1. Build immutable runtime (as non-root)
./Hecate-Runner/scripts/prepare-service-runtime.sh ./Hecate-Core /tmp/hecate-stage

# 2. Scaffold isolated customer workspace
WS=/var/lib/hecate/customers/<customer-slug>
./Hecate-Runner/scripts/init-customer-workspace.sh --workspace "$WS" --public ./Hecate-Public
# REQUIRED: replace "$WS/knowledge/environment.md" with verified customer estate facts only

# 3. Copy pilot-safe Elastic templates (keep DRY_RUN=true and AUTO_RECONCILE=false)
sudo install -d -m 0750 /etc/hecate
for r in reader writer slack; do
  sudo install -m 0600 "./Hecate-Runner/deploy/service-env/elastic/${r}.env.example" "/etc/hecate/${r}.env"
done
# Populate endpoints, index pattern(s), distinct API keys, LLM/TAVILY/Slack tokens & RBAC IDs

# 4. Validate and install without Docker or hecate-bas-broker
./Hecate-Runner/scripts/setup-services.sh --check --no-bas \
  --core ./Hecate-Core --workspace "$WS" --env-dir /etc/hecate --runtime-stage /tmp/hecate-stage
./Hecate-Runner/scripts/setup-services.sh --no-bas \
  --core ./Hecate-Core --workspace "$WS" --env-dir /etc/hecate --runtime-stage /tmp/hecate-stage

# 5. Bootstrap ATT&CK STIX data on a fresh operator/service HOME, then verify health
HECATE_WORKSPACE="$WS" hecate-agent attack update
systemctl is-active hecate-runner-daemon hecate-runner-maintenance hecate-slack-bot
HECATE_WORKSPACE="$WS" hecate-runner doctor
```

Before enabling live rule deployment for the single pilot hunt, confirm:
- `audit-siem --target elastic_eql --live --no-reconcile` and `sync-queries` succeed cleanly using `writer` or `slack-readonly` (`reader` lacks Kibana `feature_siem.read` and receives `403`).
- Live deploy of a `planning` / `parked` / `publish_check: block` hunt is refused (`DeployBlockedError`).
- Target index `_field_caps` contains every field required by the pilot hunt rule.

After `deploy-queries --live`, complete the post-deploy activation step explicitly:
- `deploy-queries --live` creates Kibana rules **`enabled: false`** with `interval: 5m`, `from: now-6m`, and `actions: 0` (fail-closed default).
- Enable the rule, set the agreed schedule/lookback, and attach alert actions (`action_type_id`, `group: "default"`, `frequency.notifyWhen` in the Kibana Detection Engine Rules API).
- **Baseline license tier (`Elastic Basic`):** Kibana 8.17.4 Basic enables only **`.index`** and **`.server-log`** connectors. **`.slack`**, **`.slack_api`**, **`.webhook`**, **`.email`**, **`.jira`**, **`.teams`**, and **`.pagerduty`** require **Gold+**; **`.servicenow`** requires **Platinum**. Because the initial pilot target is **Elastic Basic**, route alert notifications through Hecate's Slack bot or signal polling rather than native Kibana rule actions (and keep `actions: 0` on Kibana rules unless a customer upgrades to Gold+).

---

## 4. Operational drills (record results during pilot)

Run each drill once in the approved pilot environment and record operator
observations, elapsed recovery time, and any undocumented step.

| Drill | Procedure | Pass criteria | Observed / Recovery time |
| --- | --- | --- | --- |
| **1. Credential rotation** | Create replacement `reader` / `writer` keys → update `/etc/hecate/{reader,writer}.env` → restart affected unit(s) → run read probe & confirm scheduled rule still succeeds → revoke old keys | Zero downtime beyond restart; rule continues executing post-revocation; no duplicate alerts | `Lab 8.17.4 (2026-12-27, ae3630ce): 4-key matrix PASS (mismatches=[], other_index=404); writer_v1 revoked (ES=401, Kibana=401); post-revoke run succeeded under writer_v2 (54ms index / 5ms search); cleanup 401/404, rule count 16→16. Note: slack_ro signals/search returned [] (raw receipt overall_pass=false); pilot tenant rotation TBD` |
| **2. Ingestion outage** | Pause log forwarding briefly (or query an empty approved window) → observe hunt sweep output & alert rule execution → restore forwarding | Reports honest `clean`/`0 matches` within tested scope (no false "compromise absent" claim); resumes matching after restore without duplicate alerts | `Synthetic 8.17.4 (2026-12-27): PASS — 0 matches, 0 new alerts, 3/3 recovery alerts, 0 dupes` |
| **3. Runtime upgrade** | Stage next pinned runtime with `prepare-service-runtime.sh` → run `sudo python3 scripts/update-service-runtime.py --runtime-stage <new-stage>` | Automatically skips absent `hecate-bas-broker`; all 3 core services return `active`; `release-manifest.json` reflects new SHAs; outbox canary passes | `<TBD — real VM rehearsal>` |
| **4. Rollback** | Repoint `/opt/hecate/runtime` symlink atomically to previous `/opt/hecate/releases/<prev>` (and restart 3 units), and test `hecate-runner undeploy-queries <HUNT-ID> --live` if a rule must be pulled | Previous release active within RTO; removed rule disappears cleanly from Kibana | `Synthetic 8.17.4 (2026-12-27): PASS — undeploy-queries deleted 2/2 rules in 2.27s (GET 404); symlink rollback TBD on pilot VM` |

*Synthetic 8.17.4 rehearsal note (2026-12-27, `H-0033` staged as `H-9933` in an isolated index):* fail-closed gate refused unreviewed deploy (`exit=1`, 0 rules); `source-review` + `deploy-queries --live` deployed 2 rules disabled; `_field_caps` (7/7), direct EQL (`proc` 2/2+0/4, `web` 2/2+0/3), scheduled alerts (4/4 pos, 0/7 neg, 0 dupes, lag 2.11–5.11s), Basic `.index` action connector delivery (2/2 signals + 2/2 action docs, lag 2.64–5.57s, 0/2 neg), and drift/restore/undeploy all passed. These synthetic results do **not** replace real tenant baselining or the admin-session role-key tests above.

---

## 5. Go / Hold scorecard

- **Decision:** `[ ] GO` / `[ ] HOLD` (date: `<YYYY-MM-DD>`, tenant: `<customer-slug>`, hunt: `<H-XXXX>`)
- **Pinned revisions:** Core `<sha>`, Runner `<sha>`, Elastic/Kibana `<version>`
- **Evidence attached:**
  - [ ] Signed `knowledge/environment.md` & `_field_caps` snapshot
  - [ ] `hecate-runner doctor` & CI results for deployed SHAs
  - [ ] Synthetic positive + near-miss benign control receipts (event IDs, alert ID, timestamps — labeled synthetic)
  - [ ] Observation-window real-telemetry baseline (alert count, FP rate, ingestion lag)
  - [ ] Completed operational drill table (rotation, outage, upgrade, rollback)
  - [ ] Operator feedback & runbook updates applied
- **Still requiring separate validation:**
  - Additional datasets not onboarded in this tenant (e.g., CloudTrail, Entra/Azure/O365 audit, DNS answers)
  - Remaining hunts in `customer-pack-2026-12-19` (`status: experimental`)
  - Non-Elastic backends (Splunk, Sentinel, CrowdStrike, Rapid7, SentinelOne)
  - Additional customer tenants (one VM per customer unless systemd units are parameterized)

## Review before enabling a customer rule

Live deployment and reconciliation require an explicit publication pass,
an approved analyst decision and a source review bound to the current hunt.
Legacy records with missing attestations also stop. Preview remains available.
For release-tier hunts the query inventory must exactly match the reviewed
Sigma and native files, including names. Keep private evidence outside that tree.

Run `hecate-runner source-review H-XXXX` to inspect the digest after review
and validation metadata are final. A changed claim or inventory requires fresh
review. A successful review does not establish that the tenant has the required
fields, that a scheduled alert fired, or that paging is appropriate.
