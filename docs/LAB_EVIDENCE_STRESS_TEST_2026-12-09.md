# Lab evidence stress test — 2026-12-09

## Scope

Stress-tested BAS credit classification, live-deployment blockers, and automatic
hunt handling for explicitly marked lab telemetry. Tests used controlled
`SafeExecutionResult` fixtures; no production SIEM or endpoint data was changed.

## Bugs reproduced and fixed

1. **Mixed lab and non-lab batches inflated production counts.** With two
   retrieved matches (one lab-marked, one unmarked), triage received only the
   unmarked event, but hunt history still recorded both as production findings.
   The scheduler now records only retrieved non-lab events and passes only
   those events to production history.

2. **A truncated lab sample was counted as production activity.** With five
   SIEM matches but one retrieved, explicitly marked lab event, the count
   mismatch prevented the lab-only guard from firing; the aggregate count of
   five was written to the hunt as production findings. The scheduler now
   retains the raw total in the watermark, labels unreturned matches as
   unclassified, and writes no production finding for an all-lab returned
   sample when the result set is incomplete or inconsistent. Slack reports
   this separately from a complete lab-only result.

3. **Synthetic BAS aliases and string booleans could appear live.** Provider
   aliases such as `synthesized-probe` and explicit `live: "false"` metadata
   could bypass checks that only recognized `mock` or a YAML boolean `false`.
   BAS credit and deployment safety now reject these aliases and normalized
   false-like values.

## Validation

- Focused execution, deploy-safety, BAS-honesty, and promotion tests: **55
  passed**.
- Full Runner suite as root: **2,612 passed, 4 skipped**; four permission-only
  tests failed because root bypasses mode-bit restrictions. Re-running those
  four as the workspace user passed **4/4**.
- Ruff lint and formatting checks: **passed**.
- The previous lab-only regression remains covered; mixed and partial result
  cases now have dedicated tests.

## Limits

Only explicit lab markers are filtered. Unmarked events remain eligible for
triage; provenance cannot be inferred from event content. A partial result
with both lab and non-lab samples records only the retrieved non-lab sample
count and calls out any unreturned matches as unclassified. Failed withheld
holdouts still require independent remediation and retesting.
