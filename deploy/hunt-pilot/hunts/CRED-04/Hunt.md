# H-0112 | CRED-04 | Scheduled task command in a Windows user folder

**Planning draft · T1053.005 · Analyst review pending**

## LEARN — Prepare the hunt

### Hypothesis Statement

Which task registrations or edits specify a program in Downloads or a local temporary directory without an approved change?

### Threat Context

Source CTI:

> Defensive review of Windows scheduled task changes, MITRE ATT&CK T1053.005. Microsoft documents Security event 4698 for task creation and 4702 for updates. TaskContent for creation and TaskContentNew for updates can carry an XML task definition. Review the executable in the Exec action Command element for unexpected programs in user Downloads or local Temp folders. Do not match arbitrary XML descriptions. Check trigger, run-as principal, creator, change record, task history and known updaters. Registration alone does not establish execution.

### Evidence and scope

Research summary

- [Reference 1](https://attack.mitre.org/techniques/T1053/005/)
- [Reference 2](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4698)
- [Reference 3](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4702)

The Windows scope and path filters are investigation choices. The sources do not establish an incident or local telemetry coverage.

## OBSERVE — Expected behavior

Use Windows Security 4698 for creation and 4702 for updates. Map Actions/Exec/Command from TaskContent on creation and TaskContentNew on update to a local TaskExecCommand keyword. Emit one row per command, preserving the original record ID. Remove surrounding paired quotes. Retain full drive-based .exe paths. Keep arguments and descriptions out of the command field.

## CHECK — Execute and analyze

Confirm the approved tenant, endpoints, exact index, UTC window and a known control. Verify full field lengths and audit coverage on those endpoints. Use the reviewed EQL for read-only searches. Map EventID to event.code, Channel to winlog.channel, Provider_Name to winlog.provider_name and the remaining event keys to winlog.event_data with original casing. Require host.os.type windows and a verified host.id.

Confirm the task name, initiating account, principal, triggers, enabled state and approved change. Compare old and new definitions, then use task history and process telemetry to determine whether it ran. Group multiple actions by device, source event ID and time.

**Coverage limits** — TaskExecCommand is a derived field. Missing or malformed XML is an evidence gap. Non-Exec actions, alternate directories, variables and programs supplied only as arguments require separate coverage. A registration alone cannot demonstrate execution.

## KEEP — Record the decision

The isolated Elastic scheduler produced 4 alerts on 103 synthetic records. One approved example deliberately matched. The result applies only to this query revision and mapping. Record unique event references, query revision, disposition, unresolved gaps and action owner privately. Missing coverage is inconclusive. Escalate corroborated unauthorized activity through the approved channel.

Hecate Runner generated the draft hypothesis. Quality review narrowed the scope and corrected the executable rule. Source attestation and representative validation remain pending. Production alerts stay disabled.
