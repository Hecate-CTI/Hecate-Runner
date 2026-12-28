# 01  •  Recovery service settings

**Question**  Did a service configuration change reduce recovery options on a protected server?

**Selection**  Match Windows Sysmon event 13 from its operational channel. Check the exact service Start value for VSS or wbengine under the current or a numbered control set. Require the observed disabled DWORD rendering. Validate the service inventory and exact TargetObject and Details formatting locally. Other renderings, registry providers and missing value data are outside this query.

**Triage**  Check whether a numbered control set is active. Identify the writer, account, process ancestry, prior value and change ticket. Confirm actual backup success, shadow-copy availability and the latest restore test with the service owner. The value alone cannot establish a previous state, deletion, outage or malicious intent.

**Synthetic evidence**  The standard, alternate-control-set and planned maintenance rows matched. Similar service names, unrelated registry values, missing fields, different sources and ordinary startup values stayed quiet. The maintenance match requires a ticket comparison.

[MITRE T1490](https://attack.mitre.org/techniques/T1490/) · [Sysmon event 13](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon) · [Windows service configuration](https://learn.microsoft.com/en-us/windows-hardware/drivers/install/hklm-system-currentcontrolset-services-registry-tree) · [Windows Server service inventory](https://learn.microsoft.com/en-us/windows-server/security/windows-services/security-guidelines-for-disabling-system-services-in-windows-server)
