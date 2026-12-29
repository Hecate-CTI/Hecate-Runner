# Hecate's product goal

Owner direction, 29 December 2026. Hecate should turn previously unseen threat intelligence into original, tested hunt packs that an analyst can approve for customer use. A user should supply a report and be able to run the workflow themselves, without a developer hand-writing detection logic for that report.

Keep engineering focused on this outcome. Defer additional hand-built packs, unrelated features and infrastructure upgrades until the workflow has demonstrated it on unseen intelligence. Reuse existing ingestion, models, Sigma, Elastic, controls and delivery tools where they help.

## Sequence

1. **Interpret the report.** Use Hecate's existing model infrastructure to extract discrete reported behaviors, exact evidence, context and candidate telemetry requirements. Distinguish observations from capabilities, advice, negation and uncertainty. Record omissions and unsupported content.
2. **Generate new logic.** Compose original, testable hypotheses and queries from the evidence and available telemetry. Record missing fields, unsupported operations, ordering and correlation assumptions. Preserve links to the original evidence.
3. **Test and refine.** Generate positive, benign and boundary controls. Execute in isolation, compare exact evidence and grouped findings, identify false positives, repair and re-test. Preserve failed attempts.
4. **Benchmark.** Use independent, previously unseen intelligence and analyst labels. Measure evidence accuracy, behavior coverage, abstentions, generated detection quality, false positives and cost. Keep development examples separate from evaluation.
5. **Integrate and deliver.** Connect the stages to the existing automated pipeline. Demonstrate an end-to-end run with a new report, reviewable customer pack, validation evidence, explicit gaps and analyst approval before release.

## How to judge progress

Measure what the system can infer, generate and verify for a new report outside the existing 23 profiles. Matching an existing profile is useful but cannot demonstrate original detection generation. Keep synthetic, representative and customer evidence distinct. No automatic customer access, release, alerting or deployment follows from a passing test.
