# WIN-03 | Rundll32 or Regsvr32 references a DLL under a user profile

**Planning draft · Analyst review pending · T1218.010, T1218.011**

## LEARN — Prepare the hunt

### Hypothesis Statement

Which Rundll32 or Regsvr32 processes reference libraries below a user Downloads or local Temp folder outside expected installation activity?

### Threat context

MITRE describes anomalous library use by both utilities. The choice of Downloads and local Temp is a local filter for review. Neither utility identity nor library execution is established by a name.

- [Reference 1](https://attack.mitre.org/detectionstrategies/DET0475/)
- [Reference 2](https://attack.mitre.org/detectionstrategies/DET0282/)

## OBSERVE — Expected behavior

Check process.executable and process.command_line for a direct DLL path under a drive-based user Downloads or AppData/Local/Temp folder. The primary search includes events with missing, trusted and untrusted signature metadata.

## CHECK — Execute and analyze

Confirm the approved assets, time window, source labels and known control before interpreting results. Use Elastic EQL for the scoped read-only search.

Use trusted-subset.eql only when process.code_signature.trusted is boolean and process.code_signature.subject_name is a keyword. It returns a subset with a trusted process signature and one of three Microsoft publisher labels. Keep all other primary matches for review. Confirm executable identity, library signature, module load, file origin and parent separately. Compare with installation or repair tickets.

**Coverage limits** — The subset concerns the utility, never the DLL. Nonstandard publisher labels, renamed binaries, relative paths, unexpanded variables and other folders limit coverage. The command line can mention a library without loading it.

## KEEP — Record the decision

On 84 synthetic records from this pack the primary query matched 8 and left 76 quiet. Authorized activity accounted for 1 of those matches. The results apply to the supplied fixtures only.

Record the query revision, eligible records, match counts, explanations and unresolved gaps in a private case. Escalate corroborated unauthorized activity through the agreed incident channel. Leave paging off.
