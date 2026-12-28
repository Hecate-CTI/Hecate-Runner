# WIN-01 | Office directly starts a command or script interpreter

**Planning draft · Analyst review pending · T1059**

## LEARN — Prepare the hunt

### Hypothesis Statement

On scoped Windows endpoints, which Office applications start a command or script interpreter outside known document workflows?

### Threat context

Microsoft describes this behavior in its guidance on Office child processes. Word, Excel, PowerPoint, OneNote and Access are the scoped parents. The child list and the decision to review only direct relationships are local choices.

- [Reference 1](https://learn.microsoft.com/en-us/defender-endpoint/attack-surface-reduction-rules-reference)

## OBSERVE — Expected behavior

Check process.parent.executable and process.executable on the same process start. The child must be Cmd, PowerShell, Pwsh, Cscript or Wscript. Full paths with Windows separators are required.

## CHECK — Execute and analyze

Confirm the approved assets, time window, source labels and known control before interpreting results. Use Elastic EQL for the scoped read-only search.

Compare document origin, signer, parent process ID and account with known workflows. Check the child’s arguments, newly created files and subsequent connections. A legitimate add-in or a document automation job can cause this match.

**Coverage limits** — Indirect descendants, name-only fields, renamed binaries and missing parent paths are outside scope. If this event also matches WIN-02, keep both labels on one case.

## KEEP — Record the decision

On 84 synthetic records from this pack the primary query matched 9 and left 75 quiet. Authorized activity accounted for 2 of those matches. The results apply to the supplied fixtures only.

Record the query revision, eligible records, match counts, explanations and unresolved gaps in a private case. Escalate corroborated unauthorized activity through the agreed incident channel. Leave paging off.
