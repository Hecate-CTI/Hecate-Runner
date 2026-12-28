# H-0109 | CRED-01 | Unexpected process access to LSASS from a Windows user folder

**Planning draft · T1003.001 · Analyst review pending**

## LEARN — Prepare the hunt

### Hypothesis Statement

Which user-folder callers obtained sensitive access to the Windows Local Security Authority process without an approved explanation?

### Threat Context

Source CTI:

> Defensive Windows monitoring brief. MITRE ATT&CK T1003.001 documents the risk of unauthorized access to the Windows Local Security Authority process. Microsoft documents Sysmon ProcessAccess event 10 in Microsoft-Windows-Sysmon/Operational and the high volume from legitimate diagnostic tools. Windows endpoint telemetry can supply SourceImage, TargetImage and GrantedAccess. Access to lsass.exe from an unfamiliar image in a user's Downloads or local temporary folder needs investigation against known endpoint security tools, legitimate diagnostics and signer evidence. An access event alone does not establish credential theft.

### Evidence and scope

Research summary

- [Reference 1](https://attack.mitre.org/techniques/T1003/001/)
- [Reference 2](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon)
- [Reference 3](https://learn.microsoft.com/en-us/windows/win32/procthread/process-security-and-access-rights)

The Windows scope and path filters are investigation choices. The sources do not establish an incident or local telemetry coverage.

## OBSERVE — Expected behavior

Use Sysmon Operational event 10 from Microsoft-Windows-Sysmon. SourceImage must be a drive-based .exe path under a user Downloads or AppData/Local/Temp directory. TargetImage must be the standard Windows System32 LSASS path. GrantedAccess must be a hexadecimal mask with the 0x10 read bit set. Access by an approved support tool still matches.

## CHECK — Execute and analyze

Confirm the approved tenant, endpoints, exact index, UTC window and a known control. Verify full field lengths and audit coverage on those endpoints. Use the reviewed EQL for read-only searches. Map EventID to event.code, Channel to winlog.channel, Provider_Name to winlog.provider_name and the remaining event keys to winlog.event_data with original casing. Require host.os.type windows and a verified host.id.

Confirm ProcessAccess coverage and the original access mask. Check the source process GUID, start record, parent, file origin, hash, publisher and support ticket on the same device. Compare with known diagnostic and endpoint protection activity.

**Coverage limits** — This records access rights. It cannot establish a memory read or credential theft. Nonstandard Windows directories, other source locations, unrecorded access, decimal masks and missing rights require separate review.

## KEEP — Record the decision

The isolated Elastic scheduler produced 4 alerts on 103 synthetic records. One approved example deliberately matched. The result applies only to this query revision and mapping. Record unique event references, query revision, disposition, unresolved gaps and action owner privately. Missing coverage is inconclusive. Escalate corroborated unauthorized activity through the approved channel.

Hecate Runner generated the draft hypothesis. Quality review narrowed the scope and corrected the executable rule. Source attestation and representative validation remain pending. Production alerts stay disabled.
