# H-0105 | M365-01 | External forwarding destinations in Exchange changes

**Planning draft · T1114.003 · Review pending**

## LEARN — Prepare the hunt

### Hypothesis Statement

Which successful Exchange changes set an external forwarding destination outside approved business routing?

### Threat context

Exchange records inbox rule creations and edits. The cmdlet parameters identify routing actions. An external destination on a change warrants checking the effective configuration and delivery.

- [Source 1](https://learn.microsoft.com/en-us/purview/audit-log-identify-mailbox-rules)
- [Source 2](https://learn.microsoft.com/en-us/powershell/module/exchangepowershell/new-inboxrule?view=exchange-ps)
- [Source 3](https://learn.microsoft.com/en-us/powershell/module/exchangepowershell/set-mailbox?view=exchange-ps)
- [Source 4](https://attack.mitre.org/techniques/T1114/003/)
- [Source 5](https://learn.microsoft.com/en-us/office/office-365-management-api/office-365-management-activity-api-schema)

## OBSERVE — Expected behavior

Use Exchange admin audit records. Map Operation to event.action, Exchange admin ResultStatus True to event.outcome success, and set event.dataset to m365.exchange. For each Parameters name and value pair emit one row per resolved recipient, keeping the same source record ID. Map the name to m365.parameter. Resolve each destination independently against the approved tenant domain inventory. Set m365.destination_scope to external only for verified outside addresses. Leave unresolved addresses unknown and count them separately. Do not combine unrelated parameter names and values.

Use a reviewed mapping with a UTC event timestamp and scalar keyword fields. Restrict every search to one authorized tenant, index and time range. Confirm the organization.id mapping, event coverage and a known control from every required feed. Skip a source with unresolved identity or outcome semantics.

## CHECK — Execute and analyze

Run the Elastic EQL query read-only. The Sigma rule uses the same mapped fields. The normalized fields are a local contract. Verify them before using a connector's data.

Check New-InboxRule and Set-InboxRule for ForwardTo, ForwardAsAttachmentTo or RedirectTo. For Set-Mailbox inspect ForwardingSmtpAddress. Confirm the effective mailbox or rule state, intended destination, owning user and change ticket. Review actor sign-ins and approved message traces for evidence of actual delivery. Group multiple destinations by the original audit ID while retaining every recipient.

**Legitimate examples** — Approved external archive, Managed support forwarding.

**Coverage limits** — An edit can be disabled, overridden or blocked by policy. This selector misses directory aliases without resolution, non-SMTP mailbox targets, transport rules and other audit formats. Missing domain inventory makes external classification inconclusive.

## KEEP — Record the decision

The action-free lab rule produced 4 expected alerts across 96 fabricated input records. Authorized examples deliberately matched. This result does not measure customer accuracy. Record query hash, eligible population, event references, disposition and gaps privately. If any required control fails, record an inconclusive result. Escalate corroborated unauthorized activity through the approved process.

Source review and representative telemetry remain pending. Keep production alerts disabled.
