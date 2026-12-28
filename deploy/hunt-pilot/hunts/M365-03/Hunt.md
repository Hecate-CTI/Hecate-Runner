# H-0107 | M365-03 | Security info registration followed by a risky successful sign-in

**Planning draft · T1556.006 · Review pending**

## LEARN — Prepare the hunt

### Hypothesis Statement

Did a successful registration for a user precede a successful medium or high risk sign-in for that same identity in the same tenant within 30 minutes?

### Threat context

Entra records security information registration and Graph exposes sign-in risk. The sequence and time window are local hypotheses. Registration alone does not establish an MFA change, bypass or account compromise.

- [Source 1](https://learn.microsoft.com/en-us/entra/identity/monitoring-health/reference-audit-activities)
- [Source 2](https://learn.microsoft.com/en-us/graph/api/resources/signin?view=graph-rest-1.0)
- [Source 3](https://learn.microsoft.com/en-us/graph/api/resources/directoryaudit?view=graph-rest-1.0)
- [Source 4](https://attack.mitre.org/techniques/T1556/006/)

## OBSERVE — Expected behavior

For Entra directory audit data, set event.dataset to m365.directory. Map activityDisplayName to event.action, result to event.outcome, category to m365.category and activityDateTime to @timestamp. Use successful Entra UserManagement audit events for User registered security info. Map only the affected user object ID to user.id. In Microsoft Graph sign-in records use userId as user.id, createdDateTime as @timestamp, event.dataset m365.signin, event.action SignIn and status.errorCode 0 for event.outcome success. Map riskLevelDuringSignIn to m365.risk. Supply the same verified directory tenant as organization.id on both sources. Require canonical nonempty object IDs. Never join on a name, UPN, actor ID or a shared placeholder.

Use a reviewed mapping with a UTC event timestamp and scalar keyword fields. Restrict every search to one authorized tenant, index and time range. Confirm the organization.id mapping, event coverage and a known control from every required feed. Skip a source with unresolved identity or outcome semantics.

## CHECK — Execute and analyze

Run the Elastic EQL query read-only. Only the native EQL sequence implements this correlation. A single event cannot satisfy it. The normalized fields are a local contract. Verify them before using a connector's data.

Correlate a registration with a later successful medium or high risk sign-in within 30 minutes. Verify both original IDs, native timestamps, method details, device, source and recovery request. Confirm the change with the user through a trusted channel. Count each pair once using tenant and both event IDs. Inspect adjacent events because a sequence can select one of several registrations. The lab uses a 40-minute lookback every five minutes. Include at least 30 minutes of authorized history before the reporting window and report by sign-in time.

**Legitimate examples** — Help desk assisted recovery, New phone enrollment during travel.

**Coverage limits** — Missing risk visibility, hidden values, unavailable user IDs, guest ID differences, late ingestion and timestamp ties can make the sequence inconclusive. Older registrations and low-risk sign-ins are outside scope. A successful registration and a risky sign-in can both be legitimate.

## KEEP — Record the decision

The action-free lab rule produced 3 expected alerts across 96 fabricated input records. Authorized examples deliberately matched. This result does not measure customer accuracy. Record query hash, eligible population, event references, disposition and gaps privately. If any required control fails, record an inconclusive result. Escalate corroborated unauthorized activity through the approved process.

Source review and representative telemetry remain pending. Keep production alerts disabled.
