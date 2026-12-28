# Hunt index

Select only hunts whose inputs have been verified. The main EQL file is one stage of the workflow. Use the pilot runner for scoped execution and correlation.

## Windows endpoints

- [WIN-01 · Office directly starts a command or script interpreter](hunts/WIN-01/Hunt.md)
- [WIN-02 · Script hosts referencing a script in a user profile](hunts/WIN-02/Hunt.md)
- [WIN-03 · Rundll32 or Regsvr32 references a DLL under a user profile](hunts/WIN-03/Hunt.md)
- [WIN-04 · Defender reports that a protection component was disabled](hunts/WIN-04/Hunt.md)

## Active Directory

- [AD-01 · Direct additions to privileged directory groups](hunts/AD-01/Hunt.md)
- [AD-02 · Privileged network logon outside an approved source list](hunts/AD-02/Hunt.md)
- [AD-03 · Directory replication extended right outside expected activity](hunts/AD-03/Hunt.md)
- [AD-04 · Added values on Active Directory delegation attributes](hunts/AD-04/Hunt.md)

## Microsoft 365 and Entra

- [M365-01 · External forwarding destinations in Exchange changes](hunts/M365-01/Hunt.md)
- [M365-02 · Selected Microsoft Graph permission grants to applications](hunts/M365-02/Hunt.md)
- [M365-03 · Security info registration followed by a risky successful sign-in](hunts/M365-03/Hunt.md)
- [M365-04 · Global Administrator and Privileged Role Administrator grants or activations](hunts/M365-04/Hunt.md)

## Credential access and persistence

- [CRED-01 · Unexpected process access to LSASS from a Windows user folder](hunts/CRED-01/Hunt.md)
- [CRED-02 · Unexpected file reads of Google Chrome Login Data](hunts/CRED-02/Hunt.md)
- [CRED-03 · Logon registry value references a user folder executable](hunts/CRED-03/Hunt.md)
- [CRED-04 · Scheduled task command in a Windows user folder](hunts/CRED-04/Hunt.md)

## Recovery and lateral movement

- [RANS-01 · Recovery service settings](hunts/RANS-01/Hunt.md)
- [RANS-02 · Repeated remote service installations](hunts/RANS-02/Hunt.md)
- [RANS-03 · Rapid changes across shared folders](hunts/RANS-03/Hunt.md)

The two supplementary Windows EQL files are analyst context searches. They are outside the scheduled set. Scope them separately to the authorized asset and time interval. For CRED-04 the connector must extract one task command per action. The offline task_fields.py reference helper accepts the appropriate event dictionary. A malformed definition leaves an evidence gap.
