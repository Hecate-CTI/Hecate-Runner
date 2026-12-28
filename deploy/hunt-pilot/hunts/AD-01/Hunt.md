# AD-01 | Direct additions to privileged directory groups

**Planning draft · Analyst review pending · T1098.007**

## LEARN — Prepare the hunt

### Hypothesis Statement

Were additions to Domain Admins, Schema Admins or Enterprise Admins consistent with the approved identity change log?

### Threat context

Microsoft documents group membership events and the identifiers of protected groups. T1098.007 is an investigation mapping. The selected groups are a subset of potential privileged access.

- [Reference 1](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/plan/security-best-practices/advanced-audit-policy-configuration)
- [Reference 2](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/understand-security-groups)
- [Reference 3](https://attack.mitre.org/techniques/T1098/007/)

## OBSERVE — Expected behavior

Limit the search to verified domain controllers and the Windows Security provider. Inspect global and universal group additions, events 4728 and 4756. The target SID must have a domain SID structure and end in 512 for Domain Admins, 518 for Schema Admins or 519 for Enterprise Admins.

## CHECK — Execute and analyze

Confirm the approved assets, time window, source labels and known control before interpreting results. Use Elastic EQL for the scoped read-only search.

Resolve the full TargetSid against approved domains and verify the forest root for Schema and Enterprise Admins. Resolve MemberSid and SubjectUserSid separately. Check the initiating logon, change record, expected expiry, subsequent use and removal. Authorized emergency grants still deserve review.

**Coverage limits** — The query cannot validate domain ownership from a suffix. It excludes local group changes, removals, custom privileged groups and indirect privilege changes through existing nesting. Verify collection on each relevant controller. Missing actor or member details make disposition incomplete.

## KEEP — Record the decision

On 85 synthetic records from this pack the primary query matched 6 and left 79 quiet. Authorized activity accounted for 1 of those matches. The results apply to the supplied fixtures only.

Record the query revision, eligible records, match counts, explanations and unresolved gaps in a private case. Escalate corroborated unauthorized activity through the agreed incident channel. Leave paging off.
