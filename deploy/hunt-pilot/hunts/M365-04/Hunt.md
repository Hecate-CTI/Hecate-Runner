# H-0108 | M365-04 | Global Administrator and Privileged Role Administrator grants or activations

**Planning draft · T1098.003 · Review pending**

## LEARN — Prepare the hunt

### Hypothesis Statement

Did an unexpected principal obtain a direct grant, a permanent assignment or a completed PIM activation of either monitored role?

### Threat context

Entra distinguishes role assignments and completed activations from approval requests. The two selected built-in roles exercise broad authority. An activation may be authorized and temporary.

- [Source 1](https://learn.microsoft.com/en-us/entra/identity/monitoring-health/reference-audit-activities)
- [Source 2](https://learn.microsoft.com/en-us/entra/identity/role-based-access-control/permissions-reference)
- [Source 3](https://learn.microsoft.com/en-us/graph/api/resources/unifiedroleassignmentschedule?view=graph-rest-1.0)
- [Source 4](https://attack.mitre.org/techniques/T1098/003/)
- [Source 5](https://learn.microsoft.com/en-us/graph/api/resources/directoryaudit?view=graph-rest-1.0)

## OBSERVE — Expected behavior

For Entra directory audit data, set event.dataset to m365.directory. Map activityDisplayName to event.action, result to event.outcome, category to m365.category and activityDateTime to @timestamp. Use successful RoleManagement audit events. Resolve the affected role definition to its built-in template ID in m365.role_template_id. Keep the target principal distinct from the assigning actor. Inspect Global Administrator (62e90394-69f5-4237-9190-012177145e10) and Privileged Role Administrator (e8611ab8-c189-46e8-94e1-60213ab1f814). The tenant-specific directory role object ID is a different field.

Use a reviewed mapping with a UTC event timestamp and scalar keyword fields. Restrict every search to one authorized tenant, index and time range. Confirm the organization.id mapping, event coverage and a known control from every required feed. Skip a source with unresolved identity or outcome semantics.

## CHECK — Execute and analyze

Run the Elastic EQL query read-only. The Sigma rule uses the same mapped fields. The normalized fields are a local contract. Verify them before using a connector's data.

Separate direct assignments, completed permanent assignments and completed Privileged Identity Management activations. Confirm effective scope, principal type, approver, start, expiry and removal from assignment history. A generic Add member to role record cannot establish duration. Check the emergency access process and actions during the interval. Deduplicate related audit records using the tenant, assignment or correlation ID, target, role and time.

**Legitimate examples** — Approved PIM activation, Authorized emergency administration.

**Coverage limits** — The selector excludes eligibility-only records, requests, approvals alone, explicit timebound assignment completions, custom roles and indirect privilege through group membership. Missing schedule evidence leaves persistence unresolved.

## KEEP — Record the decision

The action-free lab rule produced 4 expected alerts across 96 fabricated input records. Authorized examples deliberately matched. This result does not measure customer accuracy. Record query hash, eligible population, event references, disposition and gaps privately. If any required control fails, record an inconclusive result. Escalate corroborated unauthorized activity through the approved process.

Source review and representative telemetry remain pending. Keep production alerts disabled.
