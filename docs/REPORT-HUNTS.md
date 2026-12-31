# Write Elastic hunts straight from a public report

Off by default. Set `HECATE_RUNNER_REPORT_HUNTS_ENABLED=true` to try it.

```bash
hecate-runner report-hunts report.txt --public-by NAME
hecate-runner report-hunts report.txt --public-by NAME --inventory inventory.json
hecate-runner rewrite-hunt H-0001 report.txt --public-by NAME --note "Name the parent process."
```

`--public-by` is your confirmation that the report, and any note, may go to a cloud model.
Without it nothing is sent. `HECATE_RUN_COST_CAP_USD` limits the cost of each run.

`--inventory` names the fields your data has (`hecate.field_inventory.v1`). It describes your
systems, so it stays on this machine: the model always gets the public Elastic field list. Hecate
then compares each hunt with the inventory and lists any hunt that needs a missing field as a gap.
The inventory's status, draft flag and digest are recorded with each hunt.

Each hunt is saved as its own draft, `hunts/YYYY/Qn/H-XXXX.md`, with its query in
`queries/H-XXXX/hunt.eql` and its checks in `generated.json` beside it. Start with
`research/report-DIGEST.md`: it lists the hunts, what the report describes that no hunt covers,
and the hunts that failed their checks.

Do not edit a hunt. Reject it, or use `rewrite-hunt` with a note: the new version gets its own ID
and the old one is kept as rejected. If the rewrite does not end in one sound hunt, nothing changes
and the command says why.

A hunt cannot be approved or deployed if its query changed after it was checked. If no EQL parser
is installed, or the parser cannot read the query, it also needs a passed lab run:

```bash
hecate-runner lab-check            # every report hunt without a lab result
hecate-runner lab-check H-0001
hecate-runner lab-check --inventory inventory.json
```

Pass `--inventory` to map the exact queryable fields and types from a `hecate.field_inventory.v1`
file (for example, `winlog.event_id` or `o365.audit.*`) instead of Hecate's built-in ECS list.

This runs the exact saved query on a throwaway Elasticsearch 8.17.4 container with no network, and
removes it afterwards. It needs Docker and the image named in `docs/GENERATE_PACK.md`. It costs
nothing and uses no model. A pass shows that Elastic accepts and runs the query. It does not show
that the hunt finds the activity. A query that Elastic refuses is recorded as failed and cannot be
approved. If the lab itself breaks, nothing is recorded.

## Test hunts on made-up events

```bash
hecate-runner test-hunts report.txt --public-by NAME            # every hunt from this report awaiting review
hecate-runner test-hunts report.txt H-0001 --public-by NAME
```

This uses a paid model call for each eight hunts, plus one if any hunt needs a repair. The model
writes test events from the report without seeing the queries: the real activity, two near misses
and a harmless lookalike. The lab starts first, so nothing is paid for if it cannot start.

| Result | What happens |
|---|---|
| Finds its events | It can be approved. The draft says so. |
| Also matches a near miss or the lookalike | It can be approved. The draft names each wrong match. |
| Refused by Elastic, or misses its events | It goes back to the model once. A version that passes gets its own ID and the old one is kept as rejected. If it still fails, it is blocked. |
| No usable test events | It is only run, and the draft says why. |

The events are kept in `queries/H-XXXX/test-events.json`. The same model writes the hunts and the
events, so it can be wrong the same way twice. A pass does not replace a run on real data.

Each hunt that finds its events is also translated to Sigma, for about half a cent. The rule's
Elastic form runs beside the hunt on the same events. If the results are the same, the rule and its
queries for the other targets are saved in `queries/H-XXXX/sigma.md`. If not, the draft says why.
Sequences and counts have no Sigma version. **Nobody has run the queries for other targets.** They
are kept in a document so that approving the Elastic hunt never deploys them. Add `--no-sigma` to
skip this.

## Export an approved report pack

```bash
hecate-runner report-pack H-0001 H-0002 --output review.json
```

Select one or more active, analyst-approved report hunts. Every query must still match its
checked digest and have a passed lab run. The command checks the whole selection before creating
a new local JSON file. It refuses to overwrite a file.

`reports` says what the pack does not cover, for each run of a report behind its hunts: the
behaviours no hunt covers (`not_covered`), the hunts from that run that are not in the pack and
their status (`hunts_not_in_pack`), and the full `summary`. If `research/report-DIGEST.md` is
missing or damaged, no pack is written.

Each entry includes the exact EQL, evidence quote, report digest, approval details, generation
metadata, lab result and warnings. A lab run without test events has a warning and null
`test_events`. A run marked tested requires the saved events. Review any near misses and benign
matches. Optional `sigma.md` stays a document inside the JSON. Its conversions have **not run on
other platforms**. Export makes no model calls and grants no release or deployment approval.
