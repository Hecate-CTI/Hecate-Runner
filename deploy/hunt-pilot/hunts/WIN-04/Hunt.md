# WIN-04 | Defender reports that a protection component was disabled

**Planning draft · Analyst review pending · T1685**

## LEARN — Prepare the hunt

### Hypothesis Statement

Which Defender disable events on managed Windows assets lack an approved explanation or a verified restoration?

### Threat context

Microsoft documents distinct events for real-time protection, scanning for unwanted software and virus scanning. A disable event establishes a reported state change. Intent and attribution require separate evidence.

- [Reference 1](https://learn.microsoft.com/en-us/defender-endpoint/troubleshoot-microsoft-defender-antivirus)
- [Reference 2](https://attack.mitre.org/detectionstrategies/DET0497/)

## OBSERVE — Expected behavior

Require the Defender Operational channel, its provider and event.code. Inspect 5001, 5010 and 5012. A routine configuration event such as 5007 is outside this selector. The query does not infer that a particular user changed policy.

## CHECK — Execute and analyze

Confirm the approved assets, time window, source labels and known control before interpreting results. Use Elastic EQL for the scoped read-only search.

On the same host and after the disable time, inspect restoration-context.eql. Pair 5001 with 5000, 5010 with 5009, and 5012 with 5011. Check later disable events, device status, log continuity, policy rollout and endpoint administration evidence. Use approved maintenance and product transitions as comparisons.

**Coverage limits** — Recovery is a separate search. The analyst must match the host, component, sequence and interval. Missing restoration evidence leaves the duration unknown. Use the endpoint console to resolve gaps. Other endpoint security products require separate hunts.

## KEEP — Record the decision

On 84 synthetic records from this pack the primary query matched 5 and left 79 quiet. Authorized activity accounted for 1 of those matches. The results apply to the supplied fixtures only.

Record the query revision, eligible records, match counts, explanations and unresolved gaps in a private case. Escalate corroborated unauthorized activity through the agreed incident channel. Leave paging off.
