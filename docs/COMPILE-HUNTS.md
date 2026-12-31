# Compose and test hunts from evidence

Use `generate-pack --telemetry` with the paired Core and Runner builds. The existing `compile-hunts` command calls the same compiler and also accepts explicit model call and token budgets. It generates private, experimental hunt drafts for unfamiliar intelligence. It has no hunt catalog lookup, customer connection, alert or deployment step.

For a first run without a model, try the [offline walkthrough](first-hunt/README.md).
For new private input, set `HECATE_LOCAL_LLM_MODEL` to an installed local
Ollama model tag. Set `HECATE_LOCAL_LLM_BASE_URL` if the server uses a
different address. Private extraction uses the local provider.

## Run on a report

With a local model configured as described in [behavior extraction](BEHAVIOR-EXTRACTION.md), run

```bash
.venv/bin/hecate-runner generate-pack examples/composition/report.txt review.zip \
  --telemetry examples/composition/telemetry.json
```

For repeatable runs, extract once and reuse the private evidence file. Only the first command calls the model.

```bash
.venv/bin/hecate-runner extract-behaviors examples/composition/report.txt behaviors.json
.venv/bin/hecate-runner generate-pack examples/composition/report.txt replay.zip \
  --telemetry examples/composition/telemetry.json --behaviors behaviors.json
```

Replace the input with an approved UTF-8 text report, Hecate feed item with a string `content`, or a directory containing only reports. Keep the mapping, extraction and output files outside any input directory. Supply new output paths. Input is private and stays on the local model unless you add `--public-by NAME`. Only public input can use a cloud model through `--provider` or `--model`. The same 16-call and 128,000-token budget defaults and overrides apply as in Phase 1. Replay verifies file and content hashes, passage exclusions, spans, claim labels and passage coverage against the original reports. It cannot prove that the model found every action or interpreted the text correctly. Use trusted local extraction files.

A telemetry description here uses `hecate.telemetry.v1`. The optional
field inventory in [report hunts](REPORT-HUNTS.md) uses a different schema.
Open `composition.json` in the ZIP before reviewing the queries. Exit 2
with `no_candidates` means you should inspect the gaps and exclusions.

## Test the generated pack

Add `--lab` to either generation command to run the existing pack lab. Use an existing Docker installation with the pinned Elastic 8.17.4 image cached. See [pack validation](GENERATE_PACK.md#validation). The temporary node has no network or host mounts. Inventory-derived controls include private literal values. The lab uses synthetic keyword fields and a date timestamp. It never reads customer data. The 64-candidate limit bounds the number of test indices per run.

Each single-event test varies or omits one predicate or scope field at a time and compares Sigma and Elastic against the expected event IDs. For sequences, the lab checks both event IDs in order, the join keys, changed predicates and times one millisecond inside and outside the window. These examples derive from the selected terms, so a passing result can still reflect an incorrect interpretation of the report. Check the original source and use independent benign and positive examples before approval.

Read `composition.json` under `lab` for the control labels in event ID order starting at zero, expected IDs, query digests and result. A mismatch stops packaging and returns a nonzero exit. An absent lab result means this build did not establish a pass. No automatic release follows.

## Use the existing draft cycle

```bash
.venv/bin/hecate-runner draft --file examples/composition/report.txt --telemetry examples/composition/telemetry.json
```

Use a private workspace. For scheduled intake set `HECATE_RUNNER_DRAFT_TELEMETRY` to the inventory path. This selects the same local extractor and compiler in the existing orchestrator after intake. It skips external enrichment, research, publishing, notifications and deployment for the review. It does not change separate feed polling, sweep jobs or existing schedules. Configured intake quotas and source evidence budgets still apply. Manual and feed drafts hash the supplied content. Batch builds hash the original file including the envelope for JSON inputs.

The usual review gate, native translation and configured synthetic replay still run. A private archive under `.hecate/reviews/` requires parity with the accepted EQL. This cycle does not start Docker. Use the explicit pack command above for Elastic tests. An unsupported operation remains a gap. A connector inventory cannot implicitly authorize another profile's fields.

`draft_created` records a saved planning document. Read `generation` separately for accepted rules with native translations, sequence count, gaps, rejections and available replay and holdout results. An untested draft can be saved successfully. Exit 2 signals no queries, incomplete generation on a saved draft or failed replay. Exit 1 signals a cycle error. Disabled generation, parked items and empty queues have separate outcomes. No generation result authorizes release.

## Describe a telemetry source once

The [example inventory](../examples/composition/telemetry.json) is fictional. For your own use copy it, set `environment` to `declared` and populate it from the connector's actual normalized schema. A declaration captures an assumption. Check coverage and data quality separately.

- Use a unique `dataset` per stream and list applicable Phase 1 `families`. A family is a routing hint. Check the underlying source passage for ambiguous family assignments, particularly `other`.
- Give actual dotted fields and types in `fields`. Include `@timestamp` as date or date_nanos. The dataset, scope and selectors require keyword, constant_keyword or wildcard. Choose `host.id` or `organization.id` as scope. Host-scoped Windows, Linux and macOS observations require `host.os.type`.
- Map normalized `operation_field` values to exact verb aliases in `operations`. For example, the sample maps “spawned” and “launched” to the same process start value. Keep aliases unique within a field. Do not insert queries.
- For each required target field in `dimensions`, map normalized values to phrases in the reported object. Every dimension must resolve to one value. Alternatively or additionally, use `literals` for a complete file_path, file_name, domain, child_name or parent_name. Process names currently require .exe. A parent alone cannot establish a target. Path support is deliberately narrow. Unsupported forms remain gaps.
- To support correlation, declare a stable `principal` field alongside the scope. The compiler requires two supported actions in one passage and dataset, an explicit shared subject, “then”, and one stated time bound in whole seconds, minutes or hours up to one hour. Ambiguous sequences are held. Individual actions may still yield independent queries.

The example combines a start operation, parent, child and OS into one predicate. It also combines a directory export with a dashboard deletion in that order, grouped by tenant and user within five minutes. The latter searches across principal types. Verify the service account role and dashboard sharing status manually. The broad verb “accessed” has no mapping and the capability statement is excluded. Neither becomes a query.

## Review each draft

The ZIP is created with mode 0600. Keep it private. Literal values, operation names and source fingerprints may be sensitive. The manifest covers the other files with SHA-256. It provides consistency checks, without authenticating the author.

1. Read `composition.json` for candidate counts, assumptions, excluded passages, unsupported operations, ambiguous mappings, missing fields and rejected correlations. Its telemetry hash covers the normalized inventory serialized as sorted, indented JSON with a trailing newline.
2. Follow evidence links to the original file SHA-256 and the zero-based, end-exclusive Unicode offsets in decoded content. A query can link to multiple sources. A sequence links each step to its own action and object offsets.
3. Inspect each Hunt.md and rule.eql. Single events also have experimental Sigma with exact case-sensitive selectors. The sequence is EQL only. Confirm that the target backend supports the same semantics. Apply the authorized asset or tenant filter and time window externally before searching. Review clock skew, identifiers, legitimate workflows and missing telemetry.
4. Treat individual matches as leads. A supported operation on a resource type can be routine. The example tests use synthetic data only. The [roadmap](HECATE-ROADMAP.md) describes independent benchmarking and client delivery. Keep these ZIPs outside the published pack and pilot paths.

Exit 0 means at least one draft. Exit 2 means only gaps or exclusions, with a ZIP for review. Exit 1 means invalid inputs or incomplete extraction. Run Phase 1 separately to diagnose model errors. Inventory and replay inputs are limited to 1 MiB and 64 MiB respectively.

## Reproduce the development check

Generate the first review ZIP above, then compile the second example and run the optional integration check. It needs Docker and the pinned Elasticsearch 8.17.4 image already cached. The disposable node has networking disabled and no host mounts. The script only supports the two fictional reports with the included inventory.

```bash
.venv/bin/hecate-runner compile-hunts examples/intelligence/workspace.txt previous.zip \
  --telemetry examples/composition/telemetry.json
.venv/bin/python scripts/verify-composition.py review.zip previous.zip
```

The check compares exact event IDs and ordered pairs against manually specified expected results on 25 synthetic events. It also parses each Sigma rule and compares its evaluation with the expected IDs. This is a development regression test. Model output can vary. The operator kit includes fixed extractions for repeatability.
