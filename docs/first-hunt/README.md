# Generate your first review pack offline

A short incident report says Word launched PowerShell. How can you distinguish
that from someone starting PowerShell from Explorer? Try the same report with
two inventories of the fields your endpoint logs could provide.

This exercise runs Hecate's parser and pack compiler on **synthetic data**.
You need no API keys, model server, Docker or SIEM. It writes local review
files and executes no query. See [onboarding](../ONBOARDING.md) for installation.

## 1. Extract and inspect the evidence

Run the blocks in order in one Bash shell, from the `Hecate-Runner` checkout
with its environment active. This particular sentence fits Core's built-in
Windows process parser. The Python example stops if extraction needs a model.
For other reports, use the [extraction command](../BEHAVIOR-EXTRACTION.md)
with a configured provider.

```bash
case_dir=docs/first-hunt
out="$(mktemp -d)"
echo "$out"
cat "$case_dir/report.txt"
python - "$case_dir/report.txt" "$out/evidence.json" <<'EXTRACT'
import json
import sys
from pathlib import Path
from hecate_agent.core.source_extraction import SourceExtractionSession
from hecate_runner.commands.behaviors import analyze

class OfflineSession(SourceExtractionSession):
    def complete(self, *args, **kwargs):
        raise RuntimeError("This exercise requires no model calls")

result = analyze(Path(sys.argv[1]), OfflineSession())
if result["status"] != "review":
    raise SystemExit("Check the sample report and your Core and Runner versions")
Path(sys.argv[2]).write_text(json.dumps(result, indent=2), encoding="utf-8")
EXTRACT
python -m json.tool "$out/evidence.json"
```

Compare the three sentences in [report.txt](report.txt) with the output.
Look for one process launch, a negative finding about exfiltration, advice
to administrators and zero model calls. Offsets point into the original text.
The source hash binds this evidence to the exact file, including line endings.
You will use that same evidence for both builds.

## 2. Build a draft

```bash
hecate-runner generate-pack "$case_dir/report.txt" "$out/review.zip" \
  --telemetry "$case_dir/complete.json" --behaviors "$out/evidence.json"
python -m zipfile -l "$out/review.zip"
python -m zipfile -e "$out/review.zip" "$out/review"
cat "$out"/review/hunts/*/rule.eql
```

Expect **one single-event hunt, zero gaps and two exclusions**. The command
reports zero model calls. Read the EQL (Event Query Language) and find the
process start, Windows, parent and child constraints. A search for PowerShell
alone would answer a broader question.

| File in the ZIP | What to check |
| --- | --- |
| `composition.json` | Source and inventory digests, evidence spans, assumptions, exclusions and gaps |
| `hunts/*/Hunt.md` | Hypothesis, required fields and scope |
| `hunts/*/rule.eql` and `rule.yml` | Elastic query and corresponding Sigma rule for this single event |
| `manifest.json` | Digests of the packaged files |

## 3. Remove one field

[limited.json](limited.json) removes `process.parent.name` from the available
fields in [complete.json](complete.json). It keeps the mapping so the compiler
can explain which field the hunt needs. Both inventories use the synthetic
process stream from the [composition example](../../examples/composition/telemetry.json).

```bash
rc=0
hecate-runner generate-pack "$case_dir/report.txt" "$out/gap.zip" \
  --telemetry "$case_dir/limited.json" --behaviors "$out/evidence.json" || rc=$?
echo "Exit code $rc"
python -m zipfile -e "$out/gap.zip" "$out/gap"
cat "$out/gap/composition.json"
```

Expect **exit 2** with `no_candidates`, one gap and two exclusions. Find
`missing_or_incompatible_fields` and `process.parent.name`. The remaining logs
can establish that PowerShell started, but cannot identify its parent. Exit 1
or a missing ZIP indicates a different problem. Check the paths, input bytes
and output name. Reusing an existing ZIP name fails.

## 4. Decide what to do next

Even the full process pair could come from an authorized macro. Before relying
on it, verify the actual field values and casing, test benign alternatives, and
agree on hosts and a time window. No Elastic lab ran here.

- For your own report, [extract fresh evidence](../BEHAVIOR-EXTRACTION.md)
  and [describe your telemetry](../COMPILE-HUNTS.md). Changing the report
  invalidates the saved evidence. Keep real inputs and outputs in private storage.
- For public input, [report hunts](../REPORT-HUNTS.md) describes the separate
  model-assisted workflow with saved drafts, lab checks and analyst review.
  Its JSON export uses a different format from this ZIP.
