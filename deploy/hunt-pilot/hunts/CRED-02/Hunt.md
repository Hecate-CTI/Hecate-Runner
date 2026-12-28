# H-0110 | CRED-02 | Unexpected file reads of Google Chrome Login Data

**Planning draft · T1555.003 · Analyst review pending**

## LEARN — Prepare the hunt

### Hypothesis Statement

Which unexpected executables read a Chrome Login Data file outside known browser activity?

### Threat Context

Source CTI:

> Defensive Windows log review for browser credential store access, MITRE ATT&CK T1555.003. MITRE describes unexpected processes reading the Chrome Login Data database. Microsoft Windows Security event 4663 records audited object access. Where file auditing covers a profile, ObjectName, ObjectType, ProcessName and AccessMask can identify file reads. A non-browser process reading Chrome Login Data in a standard Default or numbered user profile warrants comparison against approved backups, migration tools, security scanners and user activity. Reading this file does not prove that any secret was recovered.

### Evidence and scope

Research summary

- [Reference 1](https://attack.mitre.org/techniques/T1555/003/)
- [Reference 2](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4663)

The Windows scope and path filters are investigation choices. The sources do not establish an incident or local telemetry coverage.

## OBSERVE — Expected behavior

Use Windows Security event 4663 on a covered file, with ObjectType File and the read-data bit set in hexadecimal AccessMask. Check the standard Chrome Default or numbered Profile directory beneath a drive-based user profile. Require ProcessName with a full executable path. Exclude the expected system, x86 and per-user Chrome installation paths only for this initial search.

## CHECK — Execute and analyze

Confirm the approved tenant, endpoints, exact index, UTC window and a known control. Verify full field lengths and audit coverage on those endpoints. Use the reviewed EQL for read-only searches. Map EventID to event.code, Channel to winlog.channel, Provider_Name to winlog.provider_name and the remaining event keys to winlog.event_data with original casing. Require host.os.type windows and a verified host.id.

Confirm file audit coverage and a valid reference event. Check the file object and affected profile, signed publisher, parent, process start time, user session and backup or migration schedule. Reconcile file and process records by device, identity and timestamp. Keep a separate audit of the excluded browser paths.

**Coverage limits** — The rule is Chrome-specific. A path cannot establish software identity. Custom profiles, other stores, file copies, audit gaps and misuse of a process on an excluded path are outside scope. A file read does not prove that a secret was recovered.

## KEEP — Record the decision

The isolated Elastic scheduler produced 4 alerts on 103 synthetic records. One approved example deliberately matched. The result applies only to this query revision and mapping. Record unique event references, query revision, disposition, unresolved gaps and action owner privately. Missing coverage is inconclusive. Escalate corroborated unauthorized activity through the approved channel.

Hecate Runner generated the draft hypothesis. Quality review narrowed the scope and corrected the executable rule. Source attestation and representative validation remain pending. Production alerts stay disabled.
