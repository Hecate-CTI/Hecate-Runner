# Continuous synthetic replay

Continuous replay evaluates independent, source-shaped positive and benign cases.
It never executes commands or expands rules. A synthetic pass does not establish
live detection or an independent holdout score.

Run `hecate-runner replay-check H-0038 --workspace /path/to/private-workspace`.
The command reads files only; it does not notify Slack. Exit codes are 0 for all
checks passed, 1 for errors/failures, and 2 when any rule lacks current cases.

Store private cases in `.hecate/replay_cases/H-0038.json`:

```json
{
  "schema": 1,
  "hunt_id": "H-0038",
  "rules": {
    "dns.yml": {
      "rule_sha256": "SHA256 of the reviewed rule file",
      "source_reference": "Primary report URL or internal evidence reference",
      "positive": [{"QueryName": "reported-threat.invalid"}],
      "benign": [{"QueryName": "example.com"}]
    }
  }
}
```

Write cases from the source procedure and legitimate alternatives, independently
of the rule predicates. Each rule needs at least one positive and one benign case.
These examples establish only the behavior tested; expand them with relevant
variants and near misses. Review the cases again whenever rule bytes change.
Missing or stale cases are **not assessed**, not detection misses. Malformed,
overlapping or explicitly mismatched platform/category cases produce errors.

Reports in `.hecate/replay_results/` list each rule's pass, failure, error or
unassessed status, required-case counts and confusion matrix. Predicate-derived
checks appear separately as `sanity_status` and never rescue a failed independent
case. Sample counts are positive and benign **rule-event evaluations**, so an
event used against two rules counts twice.

The background sweep sends Slack alerts only for changed failures/errors. The
report includes unassessed counts; these do not generate repeated tuning alerts.
Old tuning suggestions are not replay inputs and should be archived after review.
The separate analyst tuning workflow remains available. Automatic miss-based
expansions reject synthetic/placeholder evidence, already-matching events,
evaluation errors, incomplete recall and regressions against the fixed benign
smoke baseline. That baseline is limited; it cannot authorize production tuning.

## Frozen challenges for the active catalog

Use `replay-challenge` to evaluate a specific Public checkout on demand. Continuous
replay, the tuner and the customer pack builder never need the private challenge
directory. Keep it outside every Git checkout. The operator should retain a separate
record of the withheld file digest before the first evaluation.

```bash
hecate-runner replay-challenge H-0100 --workspace "$CATALOG" --cases "$PRIVATE"
hecate-runner replay-challenge H-0100 --workspace "$CATALOG" --cases "$PRIVATE" \
  --withheld-sha256 "$FROZEN_DIGEST"
```

The first command reads only the catalog regression file and visible challenges.
The second also verifies a frozen pair per rule. A digest binds content, without
attesting who wrote or reviewed it. Use separate access controls for custody.
Write the records by hand from the behavior and normal operational alternatives.
Avoid tuning on these examples. Use fresh withheld pairs for subsequent revisions.

The catalog must contain `queries/H-0100/` and `tests/replay_cases/H-0100.json`.
Both private files must cover exactly the same Sigma filenames as the catalog.
Use SHA-256 of exact file bytes, including line endings. Example toy case in
`$PRIVATE/challenges/H-0100.json` for a rule on DNS names under a test domain follows.

```json
{
  "schema": 1,
  "hunt_id": "H-0100",
  "regression_sha256": "<catalog regression file digest>",
  "rules": {
    "r.yml": {
      "rule_sha256": "<Sigma file digest>",
      "source_reference": "internal:training-exercise",
      "rationale": "Distinguish a managed update and a lookalike domain from the test namespace.",
      "probe_field": "QueryName",
      "positive": {"QueryName": "new.lab.invalid"},
      "admin": {"QueryName": "updates.invalid"},
      "near_miss": {"QueryName": "new-lab.invalid"}
    }
  }
}
```

Store the independently chosen test pair in `$PRIVATE/withheld/H-0100.json`.

```json
{
  "schema": 1,
  "hunt_id": "H-0100",
  "regression_sha256": "<catalog regression file digest>",
  "challenge_sha256": "<visible case file digest>",
  "rules": {
    "r.yml": {
      "positive": {"QueryName": "second.lab.invalid"},
      "benign": {"QueryName": "second.lab.invalid.example"}
    }
  }
}
```

Use flat, nonempty scalar fields without platform or category labels. The checker
supplies the rule's declared source, changes category and, where specified,
product for negative tests, and removes or corrupts the selected field. Choose a
field essential to the positive. To test other required fields, run a separate
visible suite. These checks exercise local Sigma semantics only. A source-specific
platform check is unavailable for rules without a product. Service-specific rules
are unsupported. Historical low-priority context matches must remain low priority.

The checker rejects repeated event groups across the new cases and against the
hunt's published examples, ignoring clock and process identifiers. Operators must
also check for semantic duplicates and overlap with other private data. Use the
visible failures to investigate. Withheld output gives a single verdict per pair.
The checker never assigns review decisions or changes rule holdout tags.

Exit 0 means every requested check passed. Without a digest, withheld status stays
`not_scored`. Exit 1 means at least one scored case failed. Exit 2 indicates an
invalid, incomplete or stale input. Treat replay of a previously examined pair as
reproduction of the original result only.

## Pinned pairs for private drafts

Use a separate private workspace to test a draft before it has an analyst-reviewed
regression suite. Copy the complete Sigma inventory to `queries/H-0001/` and any
existing regression cases to `.hecate/replay_cases/H-0001.json`. Keep the workspace
out of Git and outside the input directories used by the tuner. Prepare one flat
positive event and one flat benign event per rule from the evidence and expected
telemetry. Record the SHA-256 of the exact bytes of each rule. Save the following
structure in `.hecate/replay_holdouts/H-0001.json`.

~~~json
{
  "schema": 1,
  "hunt_id": "H-0001",
  "rules": {
    "dns.yml": {
      "rule_sha256": "replace with the lowercase hash of dns.yml",
      "source_reference": "internal incident 123, DNS timeline",
      "rationale": "Reported lookup and a separate routine resolver request",
      "positive": {"QueryName": "reported.invalid"},
      "benign": {"QueryName": "updates.invalid"}
    }
  }
}
~~~

Before scoring, store the file digest separately. Supply that original digest
for every replay of this revision.

~~~bash
hecate-runner replay-check H-0001 --workspace "$PRIVATE" --holdout-sha256 "$PIN"
~~~

The command binds each event to the rule's log source. Omit source labels from
events. The entire file must match the supplied digest, hunt ID and inventory.
Duplicate behavior groups within the hunt or shared with the supplied private
regression cases invalidate the run, even if only timestamps or process IDs
changed. The command checks only the supplied cases. A digest establishes file
identity. A reviewer still needs to establish provenance and independence.

The report separates historical generation labels, current regression results
and pinned pair scores. Unsupported rules count as unavailable and trigger exit
code 1, as do failed pairs. Missing regression coverage still returns 2 if the
remaining checks pass. Without a pin the file stays unopened. Background sweeps
never read pinned pairs. A pass grants no review, validation or deployment state.

## Distinct Windows RDP accounts per source

`replay-check` can evaluate a bounded sequence of authentication records as one
synthetic example. Select this mode in the private case file for the specific
rule. It only supports the legacy condition
`selection | count(TargetUserName) by IpAddress > N` with a positive integer
threshold, an authentication log source, LogonType 10 and a list of private
IPv4 CIDRs. An explicit Windows product and EventID 4624 are optional in the
rule. Extra predicates, other groupings and native correlation documents are
rejected. Single-event replay remains unchanged when the profile is absent.

For the regression file, use this entry inside the existing `rules` object.

~~~json
{
  "authentication.yml": {
    "rule_sha256": "replace with the exact lowercase rule digest",
    "source_reference": "private evidence reference",
    "aggregation": {"type": "windows_rdp_distinct_accounts", "window": "batch"},
    "positive": [[
      {"EventID": 4624, "LogonType": 10, "IpAddress": "10.0.0.8", "TargetUserName": "one"},
      {"EventID": 4624, "LogonType": 10, "IpAddress": "10.0.0.8", "TargetUserName": "two"},
      {"EventID": 4624, "LogonType": 10, "IpAddress": "10.0.0.8", "TargetUserName": "three"},
      {"EventID": 4624, "LogonType": 10, "IpAddress": "10.0.0.8", "TargetUserName": "four"}
    ]],
    "benign": [[
      {"EventID": 4624, "LogonType": 10, "IpAddress": "10.0.0.9", "TargetUserName": "one"},
      {"EventID": 4624, "LogonType": 10, "IpAddress": "10.0.0.9", "TargetUserName": " ONE "}
    ]]
  }
}
~~~

For a threshold of three, the first window fires and the second has just one
distinct account. Each inner list is independent. Supply 1–1,000 records per
list and up to 10,000 records per rule across the visible cases. Project inputs
to the four fields shown above and the optional `@timestamp` field. Each list
needs login evidence. Failed logons, other logon types, invalid addresses,
missing identities and the placeholder `-` cannot contribute to a match.
Names are trimmed and case-folded. Provide domain-qualified names upstream
if the same short name can identify different accounts.

Choose the time semantics explicitly.

- `"window": "batch"` treats each list as a preselected interval. The caller
  chooses its boundaries. No clock information is inferred.
- Replace that field with `"window_seconds": 600` to test a ten-minute rolling
  interval. Every record must then include an ISO 8601 `@timestamp` with a
  timezone. Replay sorts by time within each source. The oldest and newest
  qualifying records must be less than 600 seconds apart. The example duration
  is a test parameter only.

For pinned holdouts, use the same aggregation profile, digest, source reference
and a rationale. Supply a **single flat list of records per label** in place of
the lists of windows above. Freeze the full inventory before scoring. Choose
different login records for positive and benign holdouts and keep them disjoint
from visible cases. Changing a timestamp or account case does not establish
independence. Repeated records within a single holdout are permitted.

The report counts input records separately from labeled observation windows.
Each window contributes one decision to the confusion matrix, including when
several source addresses qualify. Replay outputs no account names or addresses.
The result establishes offline behavior only. It cannot create native rules,
enable deployment or attest to the source, VPN pool, field mapping or operational
time window. The single-event Sigma validator still rejects aggregate queries.
