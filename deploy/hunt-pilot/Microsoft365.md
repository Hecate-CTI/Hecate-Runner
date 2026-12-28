# Microsoft 365 · Field mapping and acceptance checks

These are local normalized field names. They require a reviewed projection or a query adapted to the connector. Do not point the lab rules at a raw tenant feed. Use scalar keywords except for the date field. Preserve the original event ID, actor, affected object and ingestion timestamp separately under the customer's retention policy.

| Local field | Exchange admin | Entra directory audit | Entra sign-in |
|---|---|---|---|
| @timestamp | CreationTime | activityDateTime | createdDateTime |
| organization.id | Verified directory tenant ID | Same tenant ID | Same directory context |
| event.dataset | m365.exchange | m365.directory | m365.signin |
| event.action | Operation | activityDisplayName | SignIn |
| event.outcome = success | ResultStatus True | result success | status.errorCode 0 |
| user.id for H-0107 | Unused | Affected user object ID from targetResources | userId |
| m365.category | Unused | category | Unused |
| m365.risk | Unused | Unused | riskLevelDuringSignIn |

Use event time in UTC. Keep failures distinct from unknown outcomes. Reject blank or placeholder IDs, ambiguous targets and mismatched guest identity contexts before the sequence. Maintain the same canonical ID representation across both streams.

## Acceptance examples

- **Forwarding.** Preserve each routing parameter and its own recipient together. An internal recipient and an unrelated external string must never form a positive pair. Resolve SMTP addresses, aliases and distribution lists before classification. Compare the exact normalized domain against the complete accepted domain set and any explicitly approved subdomain rules. A missing inventory or unresolved alias is unknown. Save the routing action as m365.parameter and the classification as m365.destination_scope. Confirm that clearing a forwarding target produces no external row.
- **Permissions.** From the actual permission change, emit one newly granted value per row. Resolve resource service principal to application ID in m365.resource_app_id. Resolve the corresponding delegated scope or app role to m365.permission, paired with delegated or application in m365.grant_type. Keep the client ID separate. Check that Mail.ReadWrite.Shared does not become Mail.ReadWrite and a removed grant does not become an addition.
- **Registration.** Test one approved pair on the same tenant and affected user and a second pair with a different tenant. A hidden risk value makes the sign-in unavailable for risk classification. Never substitute an actor ID for the affected account.
- **Roles.** Resolve m365.role_template_id from the role definition, preserving principal type, scope, request, correlation and assignment identifiers. Inspect schedule records separately. Check that an approval request alone produces no alert.

Use [Microsoft's audit schema](https://learn.microsoft.com/en-us/office/office-365-management-api/office-365-management-activity-api-schema), [directory audit schema](https://learn.microsoft.com/en-us/graph/api/resources/directoryaudit?view=graph-rest-1.0) and [sign-in schema](https://learn.microsoft.com/en-us/graph/api/resources/signin?view=graph-rest-1.0) to check source formats. The supplied fixtures start after mapping. Validate the connector projection independently with authorized known events.
