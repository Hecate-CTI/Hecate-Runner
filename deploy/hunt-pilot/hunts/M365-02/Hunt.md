# H-0106 | M365-02 | Selected Microsoft Graph permission grants to applications

**Planning draft · T1098.003 · Review pending**

## LEARN — Prepare the hunt

### Hypothesis Statement

Did a new or unexpected client receive mail modification or directory role management permissions?

### Threat context

Entra records delegated grants and application role assignments separately. These two Graph permissions warrant client and consent review. The ATT&CK mapping applies most directly to application roles. Delegated consent alone establishes no directory role.

- [Source 1](https://learn.microsoft.com/en-us/entra/identity/enterprise-apps/app-perms-audit-logs)
- [Source 2](https://learn.microsoft.com/en-us/graph/permissions-reference)
- [Source 3](https://learn.microsoft.com/en-us/entra/identity/monitoring-health/reference-audit-activities)
- [Source 4](https://learn.microsoft.com/en-us/graph/permissions-grant-via-msgraph)
- [Source 5](https://attack.mitre.org/techniques/T1098/003/)
- [Source 6](https://learn.microsoft.com/en-us/graph/api/resources/directoryaudit?view=graph-rest-1.0)

## OBSERVE — Expected behavior

For Entra directory audit data, set event.dataset to m365.directory. Map activityDisplayName to event.action, result to event.outcome, category to m365.category and activityDateTime to @timestamp. Use successful Entra ApplicationManagement audit records. Map one newly granted value per row. Resolve the resource service principal to m365.resource_app_id using its application ID. Require Microsoft Graph. Set m365.grant_type to delegated for delegated permission grants and application for app role assignments. Resolve m365.permission to the exact permission name using the resource definition and grant type. Separate the client and resource IDs. Never match consent text or a permission substring.

Use a reviewed mapping with a UTC event timestamp and scalar keyword fields. Restrict every search to one authorized tenant, index and time range. Confirm the organization.id mapping, event coverage and a known control from every required feed. Skip a source with unresolved identity or outcome semantics.

## CHECK — Execute and analyze

Run the Elastic EQL query read-only. The Sigma rule uses the same mapped fields. The normalized fields are a local contract. Verify them before using a connector's data.

Inspect Mail.ReadWrite and RoleManagement.ReadWrite.Directory. Compare the client service principal ID and app ID with the tenant inventory and the preceding 30 days of available grants. Mark first observation uncertain when history is incomplete. For delegated access identify the consenting user and whether the grant covers all principals. For app-only access check the assigned app role. Verify approval, publisher, access restrictions and subsequent activity before escalation.

**Legitimate examples** — Authorized mail processing, Approved identity governance client.

**Coverage limits** — These are two selected permissions. Updates to an existing grant, unparsed scope deltas and other APIs require separate review. Client novelty is an analyst comparison. A grant does not demonstrate access or misuse.

## KEEP — Record the decision

The action-free lab rule produced 4 expected alerts across 96 fabricated input records. Authorized examples deliberately matched. This result does not measure customer accuracy. Record query hash, eligible population, event references, disposition and gaps privately. If any required control fails, record an inconclusive result. Escalate corroborated unauthorized activity through the approved process.

Source review and representative telemetry remain pending. Keep production alerts disabled.
