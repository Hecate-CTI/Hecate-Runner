# First engagement • Windows process review

**Decision for the customer and analyst**
Which Office applications directly started a command or script interpreter on the selected Windows devices? Start with WIN-01 and one small group of workstations. The first engagement is a single supervised search. Leave scheduling off.

## Before granting access

Use a private copy of Pilot.xlsx. Keep credentials, raw events and completed workbooks out of GitHub and email.

| Owner | Record in the workbook |
| --- | --- |
| Customer lead | Engagement reference, named analyst, approved assets, UTC start and expiry for data and access, retention deadline, escalation contact and a limit on review volume |
| Elastic administrator | One tenant-dedicated index or stream, exact host IDs, HTTPS endpoint, CA trust, ingestion delay and the location of an expiring read-only key in approved storage |
| Analyst | WIN-01 source review, a known matching process event and a benign comparison, expected outcomes and a reference to the written authorization |

The customer administrator should restrict key access to the approved data. Host filters narrow the query. They do not restrict the credential itself. If other assets are present, enforce the agreed boundary at the data source or use a dedicated export.

## At the supervised session

1. Follow README.md in the extracted kit. Verify the archive checksum, choose only WIN-01, generate the plan offline and compare the exact index, asset list and UTC limits with the authorization. Record the approved plan digest.
2. Inspect a Windows process start on each selected device. Verify the timestamp, stable host ID, OS, event category and type, and full child and parent executable paths on the same event. Confirm normal delivery delay. A mapping alone cannot establish coverage.
3. Run preflight and a single manual search. Check the matching control and benign comparison against their expected event IDs. Use previously authorized examples. Do not generate new activity on customer devices.
4. Stop for missing controls, scope discrepancies, gaps, inconclusive output or excess volume. Record uncovered assets and time ranges. A quiet result only describes the data checked.
5. Review each lead with the customer. Check approved add-ins and automation before escalation. Return the reviewed summary, dispositions and outstanding coverage gaps via the agreed private channel.

## Close or extend

Record the decision in Selection and Review. Keep all other hunts on hold. Revoke the key and honor the retention deadline at closure. A recurring run requires separate approval, a validated plan and fresh successful receipts. Follow the scheduling and removal steps in README.md if approved.

The pilot was exercised with synthetic data on Elastic 8.17.4. It creates no Kibana rules and sends no notifications. Production use requires customer-specific validation and sign-off.
