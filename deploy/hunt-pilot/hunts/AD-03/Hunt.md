# AD-03 | Directory replication extended right outside expected activity

**Planning draft · Analyst review pending · T1003.006**

## LEARN — Prepare the hunt

### Hypothesis Statement

Can use of the replication changes-all right be attributed to an expected principal and host?

### Threat context

Microsoft lists the replication extended right and the Security event that records directory access. These are leads for investigating possible abuse. The query does not establish data transfer.

- [Reference 1](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4662)
- [Reference 2](https://learn.microsoft.com/en-us/windows/win32/adschema/r-ds-replication-get-changes-all)
- [Reference 3](https://attack.mitre.org/techniques/T1003/006/)

## OBSERVE — Expected behavior

Inspect domain controller event 4662 with the exact control access mask 0x100 and the braced DS-Replication-Get-Changes-All GUID in Properties. Keep expected clients visible for comparison.

## CHECK — Execute and analyze

Confirm the approved assets, time window, source labels and known control before interpreting results. Use Elastic EQL for the scoped read-only search.

Confirm directory service access auditing and the relevant object audit entries. Check audit success versus failure and resolve SubjectUserSid. Compare SubjectLogonId to TargetLogonId in 4624 on the same controller, same boot and bounded session before the operation. Resolve source address and object. Compare the principal and host pair against the DC, synchronization and backup inventory. Investigate a mismatch or unknown pair. Do not exclude all computer accounts.

**Coverage limits** — The query matches only the braced GUID in raw Properties and the exact mask. Different renderings, combined rights and missing audit coverage can hide activity. Expected clients may dominate. No automatic session join or account exclusion occurs. If identity, source or result cannot be confirmed, leave disposition open.

## KEEP — Record the decision

On 85 synthetic records from this pack the primary query matched 4 and left 81 quiet. Authorized activity accounted for 1 of those matches. The results apply to the supplied fixtures only.

Record the query revision, eligible records, match counts, explanations and unresolved gaps in a private case. Escalate corroborated unauthorized activity through the agreed incident channel. Leave paging off.
