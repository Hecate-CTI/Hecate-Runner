# Write Elastic hunts straight from a public report

Off by default. Set `HECATE_RUNNER_REPORT_HUNTS_ENABLED=true` to try it.

```bash
hecate-runner report-hunts report.txt --public-by NAME
hecate-runner rewrite-hunt H-0001 report.txt --public-by NAME --note "Name the parent process."
```

`--public-by` is your confirmation that the report, and any note, may go to a cloud model.
Without it nothing is sent. `HECATE_RUN_COST_CAP_USD` limits the cost of each run.

Each hunt is saved as its own draft, `hunts/YYYY/Qn/H-XXXX.md`, with its query in
`queries/H-XXXX/hunt.eql` and its checks in `generated.json` beside it. Start with
`research/report-DIGEST.md`: it lists the hunts, what the report describes that no hunt covers,
and the hunts that failed their checks.

Do not edit a hunt. Reject it, or use `rewrite-hunt` with a note: the new version gets its own ID
and the old one is kept as rejected.

A hunt cannot be approved or deployed if its query changed after it was checked. If no EQL parser
is installed, or the parser cannot read the query, it also needs a passed lab run. No command records
one yet, so for now those hunts can be read and rejected but not approved.
