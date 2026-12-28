# 02  •  Repeated remote service installations

**Question**  Did the same domain identity and initiating IP install services on several targets after network logons?

**Selection**  On each Windows target, match a type 3 logon followed by a service installation within ten minutes. Require the Security provider, host ID and identical target-to-subject SID and logon ID. Use stable strings for IDs, a mapped source IP, and synchronized timestamps. Verify that the SID belongs to the intended domain. The SID pattern alone includes local accounts. Local system activity and unavailable logon identifiers can leave gaps.

**Correlation**  The pilot runner groups sequences automatically. It returns the first rolling 30-minute group per source IP and SID containing at least two distinct destination hosts. Repeated activity on one target cannot meet the threshold alone. The window uses installation timestamps. EQL sequence selection can omit overlapping pairs. Use raw logs to reconstruct the timeline.

**Triage**  Compare source ownership, service name, service image, signer, affected systems, patch window and support ticket. Verify actual execution separately in service state changes and endpoint process events. NAT, shared jump servers and reused sessions can obscure attribution.

**Synthetic evidence**  Eight host-local pairs produced two groups. The alpha and beta group needs review. The patch-a and patch-b group models an approved rollout. Different users, IPs, targets, sessions, timeouts, reverse order and interactive logons did not create extra groups.

[MITRE T1569.002](https://attack.mitre.org/techniques/T1569/002/) · [Security 4624](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4624) · [Security 4697](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4697)
