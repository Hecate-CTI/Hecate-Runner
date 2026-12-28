# AD-04 | Added values on Active Directory delegation attributes

**Planning draft · Analyst review pending · T1098**

## LEARN — Prepare the hunt

### Hypothesis Statement

Which newly written delegation settings extend trust beyond an approved service or identity?

### Threat context

Microsoft documents directory value changes in 5136 and two delegation attributes. A write can reflect an approved migration, a replacement or a grant. The account manipulation mapping is an investigation hypothesis.

- [Reference 1](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-5136)
- [Reference 2](https://learn.microsoft.com/en-us/windows/win32/adschema/a-msds-allowedtodelegateto)
- [Reference 3](https://learn.microsoft.com/en-us/windows/win32/adschema/a-msds-allowedtoactonbehalfofotheridentity)
- [Reference 4](https://attack.mitre.org/techniques/T1098/)

## OBSERVE — Expected behavior

Review domain controller 5136 Value Added records for msDS-AllowedToDelegateTo or msDS-AllowedToActOnBehalfOfOtherIdentity. Accept the raw operation code %%14674 or English Value Added.

## CHECK — Execute and analyze

Confirm the approved assets, time window, source labels and known control before interpreting results. Use Elastic EQL for the scoped read-only search.

Verify Directory Service Changes auditing and object audit entries. Match the object GUID, attribute, controller and OpCorrelationID to the deleted value if available. For service targets compare the SPN sets. For a security descriptor have an authorized identity analyst resolve added trustee SIDs and effective rights. Check the actor, change ticket, prior state, scope and expiry before escalating an unexplained expansion.

**Coverage limits** — A write alone does not establish an expansion. Removal-only events, other languages without the raw code, unconstrained delegation flags and changes hidden by missing auditing are outside this selector. A missing old value or unresolved descriptor requires follow-up.

## KEEP — Record the decision

On 85 synthetic records from this pack the primary query matched 4 and left 81 quiet. Authorized activity accounted for 1 of those matches. The results apply to the supplied fixtures only.

Record the query revision, eligible records, match counts, explanations and unresolved gaps in a private case. Escalate corroborated unauthorized activity through the agreed incident channel. Leave paging off.
