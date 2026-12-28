# Hecate   /   Elastic hunt pilot 1.0

**19 hunts · Five packs · Supervised read-only operation**

Start with one question and a small set of assets. For a Windows engagement, start with [Office child processes](hunts/WIN-01/Hunt.md) if endpoint telemetry includes executable paths and parent process paths. Confirm the source with an approved example. Use the [pilot workbook](Pilot.xlsx) to record scope and decisions.

| Pack | Use when | Keep on hold until |
| --- | --- | --- |
| Windows endpoints · 4 | Investigating script activity, unusual execution paths and protection changes | Process lineage and complete command lines are verified. WIN-04 requires Defender Operational. |
| Active Directory · 4 | Reviewing group, logon, replication and delegation changes | Windows Security auditing and destination coverage are confirmed. AD-02 requires a customer baseline. |
| Microsoft 365 and Entra · 4 | Reviewing forwarding, app grants, registration and admin changes | A connector produces the [reviewed normalized fields](Microsoft365.md), including correct tenant and user identities. |
| Credential access and persistence · 4 | Investigating process access, browser file reads, logon settings and tasks | The specific Sysmon or audit source is available. CRED-04 requires a task command projection. |
| Recovery and lateral movement · 3 | Investigating recovery configuration, repeated service installs and rapid changes on shares | Cross-host clocks, identity joins and file-write meaning are checked for the selected hunts. |

[All 19 hunt guides](Index.md) · [Field list](catalog.json) · [Test evidence](Validation.md)

## Operating boundary

This kit is for a supervised pilot. It queries an existing Elasticsearch endpoint. A Linux user timer can repeat the searches locally. It creates no Kibana rules, indexes, notifications, response actions or new accounts. Existing production approval gates remain in force. Technical verification used fabricated records. Customer acceptance, source review and production approval remain open.

Use Linux, Python 3.11 or later, and an active systemd user manager for scheduling. No additional Python packages, model endpoint or hosted APIs are needed. Keep one private site directory per engagement under a dedicated non-root account. Use the same installation path and user while a timer is installed. Store the kit separately from customer data.

## 1. Check the package offline

Verify the archive against the separately delivered digest. Extract into a new directory and run the following there.

```bash
python3 -IB pilot.py verify
python3 -IB -m unittest discover -s tests
```

The manifest checks packaged files. An independently verified archive digest establishes which package was delivered. Keep a clean copy for rollback.

## 2. Agree on access and prepare a site

Record written approval for the exact tenant, assets, index, UTC interval, escalation route, evidence retention and workload limits. Confirm source review and a known benign control. Obtain a dedicated expiring API key from the customer's Elastic administrator. Use [the reader role template](reader-role.example.json) for the exact authorized names. Require only read and view-index-metadata on those targets. Do not grant cluster management or write privileges. The client checks selected privileges, but the administrator must also check access outside the selected targets.

```bash
umask 077
SITE="$HOME/hecate-sites/customer-a"
mkdir -p "$HOME/hecate-sites"
mkdir -m 700 "$SITE"
install -m 600 scope.example.json "$SITE/scope.json"
```

Edit the private copy. Replace every placeholder with actual approved values. Use a bare HTTPS URL with its explicit port when needed. Store the encoded API key as one line in `$SITE/api-key` with mode 0600 using an approved secret manager. For private PKI, place the trusted CA certificate in `$SITE/ca.pem`. The system trust store is used otherwise. Keep credentials out of JSON, shell history, case notes and support messages.

- Use ISO UTC timestamps such as `2026-12-28T12:00:00Z`. Both the run and searched data must fall inside the approved interval. The end is exclusive. Use an expiry that leaves time for the final approved run.
- Choose entries from [hunt-options.json](hunt-options.json). Copy only approved entries into `hunts`. Each entry takes one exact index or data stream. Wildcards and comma-separated targets are rejected. For Windows, use a tenant-dedicated target and stable, unique host IDs. For Microsoft 365, provide one organization ID for the entire site.
- For AD-02 set one monitored domain SID and that identity’s exact approved IPv4 addresses. Use separate sites for different baselines. Use at least two destination hosts for RANS-02.
- The search interval ends at the current time minus `delay_minutes`. Set delay from measured ingestion lag. The default 60-minute rolling window supports all hunts. Use at least 45 minutes for RANS-02 and 35 for M365-03. Longer windows increase workload and the likelihood of a capped result.

## 3. Review and run once

```bash
python3 -IB pilot.py plan --site "$SITE"
```

Inspect `$SITE/plan.json` offline, including rendered queries, tenant, index, window, field assumptions and authorization reference. Have the operator review this exact plan. The printed digest binds the input and package version. It cannot grant customer permission.

```bash
REV='paste-the-reviewed-plan-sha256-here'
python3 -IB pilot.py preflight --site "$SITE" --approve "$REV"
python3 -IB pilot.py run --site "$SITE" --approve "$REV"
python3 -IB summary.py --site "$SITE" > "$SITE/summary.html"
```

Preflight checks TLS, reader privileges, searchable mapping types and the presence of each required field within the last 24 hours, clipped to authorized time and scope. It does not require all fields on a single event. Check each source’s meaning and known examples separately. Examine private `preflight.json`, `latest.json` and `reports/`. Review every lead with the system owner. Scope changes, changed CA content or a different kit revision require a new plan and approval.

## 4. Schedule only after review

Obtain separate scheduling authorization. Installation requires successful preflight and manual reports for this exact plan from the last hour. Use simple absolute paths without spaces or shell metacharacters. Confirm the user manager will remain active for the authorized period.

```bash
python3 -IB schedule.py install --site "$SITE" --approve "$REV"
python3 -IB schedule.py status --site "$SITE"
```

The first run starts about ten seconds after activation. Subsequent runs start five minutes after each completion. Inspect the last trigger, service result, exit code and fresh report time. Recreate the summary after subsequent runs. The timer does not send a heartbeat or alerts. A stopped user manager, failed operation or expired window can leave an older report on disk.

## 5. Interpret, stop and roll back

- **Review** means a search or correlation produced a lead. Use original evidence in the approved environment. An approved support job can produce the same behavior.
- **Quiet** means a completed search returned no qualifying leads. Coverage of unobserved assets and events remains unknown.
- **Inconclusive** means coverage, completeness or request validation failed. Stop for access errors, missing fields, incorrect scope, high volume or excessive delay. A failed check returns a nonzero process status. At 1,000 results or 16 MiB per response the client refuses incomplete coverage. Reduce the approved scope or window while preserving correlation duration. Keep a record of gaps.
- The summary counts distinct evidence groups per hunt for the current plan. Identical groups collapse across overlapping runs. Related groups can describe the same incident. RANS-02 and RANS-03 report the first qualifying interval per identity group within a search. Review raw events to reconstruct subsequent activity.

```bash
python3 -IB schedule.py remove --site "$SITE"
python3 -IB schedule.py status --site "$SITE"
```

Remove the timer before changing the kit or site path. Verify the units are inactive or absent. Remove also at expiry, since expiry stops searches but leaves the timer installed. Revoke the key and apply the agreed retention policy. Removal preserves local reports. For rollback, restore the previous verified kit in a separate directory and repeat plan review, preflight and manual testing before enabling any timer. No SIEM-side cleanup is required.

## Handling evidence

Keep reports and the workbook on approved storage. Reports can contain index names, event identifiers, source IPs, SIDs, process identifiers and registry paths. The summary omits event identifiers and customer names but still contains sensitive counts and times. Review before sharing. This kit does not upload data or enforce an automatic retention period.
