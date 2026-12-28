# 03  •  Rapid changes across shared folders

**Question**  Did one user and process modify many distinct shared files across multiple directories in a short interval?

**Selection**  Use endpoint file change events with a stable host ID, user identifier, process entity ID and a normalized UNC path. Verify that change means a file write in this feed. Exclude metadata-only operations before use. Mapped drives, server-local paths and rename-only events are outside scope.

**Correlation**  Review the first rolling 60-second interval per host, user and process with at least 20 distinct case-folded paths in at least three parent directories. The endpoints of the interval count. The thresholds and case handling are local choices. Adjust only after studying legitimate activity on the relevant shares. Preserve the original test results.

**Triage**  Compare the process signer and owner with migration, backup, synchronization and indexing schedules. Confirm content impact through authorized storage telemetry and recovery checks. High write volume alone cannot establish encryption.

**Synthetic evidence**  The burst crossing a minute boundary and an approved migration met the threshold. Repeated writes, case variants, slow changes, one folder, separate users, separate hosts, separate processes and an out-of-scope host produced no other groups.

[MITRE T1486](https://attack.mitre.org/techniques/T1486/) · [Elastic file fields](https://www.elastic.co/guide/en/ecs/current/ecs-file.html)
