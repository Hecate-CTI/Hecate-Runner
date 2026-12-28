# WIN-02 | Script hosts referencing a script in a user profile

**Planning draft · Analyst review pending · T1059**

## LEARN — Prepare the hunt

### Hypothesis Statement

On scoped Windows endpoints, do script hosts reference a script under Downloads or the local profile Temp folder outside expected user activity?

### Threat context

Microsoft describes temporary script staging. Extending the hunt to Downloads, these extensions and these host argument forms is an analyst hypothesis. A match does not identify a campaign.

- [Reference 1](https://www.microsoft.com/en-us/security/blog/2025/08/21/think-before-you-clickfix-analyzing-the-clickfix-social-engineering-technique/)

## OBSERVE — Expected behavior

Check process.executable and the full process.command_line. Scope covers drive-based user Downloads and AppData/Local/Temp paths. The PowerShell branch requires an explicit file argument ending in a PS1 path. The Windows Script Host branch expects a direct JS, VBS or WSF path. Use double quotes for paths containing spaces in the source telemetry.

## CHECK — Execute and analyze

Confirm the approved assets, time window, source labels and known control before interpreting results. Use Elastic EQL for the scoped read-only search.

Review parent activity, user role, file creation, signing and ticket history. Distinguish approved developer and support activity from unusual launches. Check the observed path and arguments manually before drawing conclusions.

**Coverage limits** — Trailing arguments, additional script-host switches, path aliases, redirection, truncated fields and alternate directories can be missed. A command-line reference alone cannot prove that a script ran.

## KEEP — Record the decision

On 84 synthetic records from this pack the primary query matched 9 and left 75 quiet. Authorized activity accounted for 2 of those matches. The results apply to the supplied fixtures only.

Record the query revision, eligible records, match counts, explanations and unresolved gaps in a private case. Escalate corroborated unauthorized activity through the agreed incident channel. Leave paging off.
