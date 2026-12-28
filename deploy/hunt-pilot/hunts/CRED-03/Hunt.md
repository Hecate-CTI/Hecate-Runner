# H-0111 | CRED-03 | Logon registry value references a user folder executable

**Planning draft · T1547.001 · Analyst review pending**

## LEARN — Prepare the hunt

### Hypothesis Statement

Which changes to logon values reference an executable in a user Downloads or local temporary folder?

### Threat Context

Source CTI:

> Defensive review of Windows logon persistence changes, MITRE ATT&CK T1547.001. Microsoft documents Run and RunOnce registry locations for current users and the machine. Windows Security event 4657 can identify audited registry value changes. When set-value audit coverage exists, look at the affected key in ObjectName, NewValue, the value name, actor and ProcessName. A newly written logon value referencing a program in a standard user Downloads or local Temp folder deserves comparison with software installs and legitimate login agents. Execution at a later logon requires separate evidence.

### Evidence and scope

Research summary

- [Reference 1](https://attack.mitre.org/techniques/T1547/001/)
- [Reference 2](https://learn.microsoft.com/en-us/windows/win32/setupapi/run-and-runonce-registry-keys)
- [Reference 3](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4657)

The Windows scope and path filters are investigation choices. The sources do not establish an incident or local telemetry coverage.

## OBSERVE — Expected behavior

Use Windows Security 4657 with set-value auditing and a suitable registry audit policy. Inspect ObjectName for an exact Run or RunOnce key under the native machine hive or a user SID of the form S-1-5-21. Inspect NewValue for a quoted executable path or an unquoted path without spaces at the start of the value. Arguments alone do not qualify.

## CHECK — Execute and analyze

Confirm the approved tenant, endpoints, exact index, UTC window and a known control. Verify full field lengths and audit coverage on those endpoints. Use the reviewed EQL for read-only searches. Map EventID to event.code, Channel to winlog.channel, Provider_Name to winlog.provider_name and the remaining event keys to winlog.event_data with original casing. Require host.os.type windows and a verified host.id.

Review ObjectValueName, OldValue, NewValue, ProcessName and the actor logon. Confirm the operation and compare with software deployment records. Check the next eligible logon for the same image and user before recording any execution finding.

**Coverage limits** — Changing a value is separate from it taking effect. Truncated strings, environment variables, alternate hives, startup folders, shortcuts and indirect interpreter arguments are outside this rule. Missing NewValue is inconclusive.

## KEEP — Record the decision

The isolated Elastic scheduler produced 4 alerts on 103 synthetic records. One approved example deliberately matched. The result applies only to this query revision and mapping. Record unique event references, query revision, disposition, unresolved gaps and action owner privately. Missing coverage is inconclusive. Escalate corroborated unauthorized activity through the approved channel.

Hecate Runner generated the draft hypothesis. Quality review narrowed the scope and corrected the executable rule. Source attestation and representative validation remain pending. Production alerts stay disabled.
