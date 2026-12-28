# AD-02 | Privileged network logon outside an approved source list

**Planning draft · Analyst review pending · T1078.002**

## LEARN — Prepare the hunt

### Hypothesis Statement

Did a monitored domain identity log on from an IPv4 address outside its approved access path?

### Threat context

Microsoft documents target identity, source address and logon type in event 4624. A valid domain logon can be legitimate. The local account and source baseline is an analyst choice.

- [Reference 1](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4624)
- [Reference 2](https://attack.mitre.org/techniques/T1078/002/)

## OBSERVE — Expected behavior

Review successful network or remote interactive Windows logons for one monitored account outside its approved IPv4 source set. Use the monitored identity and its approved sources from the customer baseline.

## CHECK — Execute and analyze

Confirm the approved assets, time window, source labels and known control before interpreting results. Use Elastic EQL for the scoped read-only search.

On receiving hosts confirm a known 4624 event. Map TargetUserSid, LogonType and IpAddress as keywords. Set the baseline SID and approved IPv4 addresses in the private site configuration. The plan renders those inputs into the query for this identity only. Keep each identity paired with its own exact source list. Replay a known approved source and an out-of-list control after editing. Check source ownership, VPN translation, access gateway records, logon ID, ticket and follow-on activity.

**Coverage limits** — This baseline covers types 3 and 10 with canonical IPv4 only. Local, loopback, placeholder, IPv6 and mapped IPv6 addresses need separate handling. No automatic privilege discovery or statistical learning occurs. A missing SID or unusable source leaves that login unassessed. An approved source can still be compromised.

## KEEP — Record the decision

On 85 synthetic records from this pack the primary query matched 3 and left 82 quiet. Authorized activity accounted for 1 of those matches. The results apply to the supplied fixtures only.

Record the query revision, eligible records, match counts, explanations and unresolved gaps in a private case. Escalate corroborated unauthorized activity through the agreed incident channel. Leave paging off.
