# Phase 1 · Extract reported behavior

The [product roadmap](HECATE-ROADMAP.md) starts with understanding an unfamiliar report. This command can extract activity without an existing hunt, technique ID or matching rule. It creates a private JSON file for analyst review and subsequent detection engineering. It creates no queries, rules or customer connections.

## Run

Use the paired Core and Runner builds. By default, extraction uses the workspace-configured LLM (`HECATE_LLM_PROVIDER` / `HECATE_LLM_MODEL` or provider API keys in `.env`, e.g. `litellm` with `anthropic/claude-sonnet-5-5`). Override with `--provider` and `--model`, or pass `--local` to force local Ollama loopback (`127.0.0.1:11434`, default `qwen2.5:7b-instruct-q4_K_M`, no cloud credentials). When no cloud provider or API key is configured, extraction falls back to local Ollama.

```bash
.venv/bin/hecate-runner extract-behaviors examples/intelligence behavior-review.json
.venv/bin/hecate-runner extract-behaviors examples/intelligence behavior-review.json --local
```

Replace the example directory with an approved report file or directory. Use UTF-8 .txt files or Hecate .json feed items containing a string `content`. It reads top-level files up to 1 MiB each and skips byte-identical duplicates. Choose a new output filename outside the input directory. The file contains original passages and is created with mode 0600. Keep it private.

The entire invocation shares a default maximum of 16 calls and a conservative 128,000-token budget. Control them with `--max-calls` and `--max-tokens`. Each model request uses a bounded group of statements from one source. Unresolved records from a damaged multi-statement response can each get one retry in smaller groups while budget remains. Inspect model_usage for attempts and each source's usage for reported token counts.

## Review a result

- **review** means there are candidates to inspect. It does not certify completeness, malicious intent or customer exposure.
- **no_candidates** means no verified candidates remained. Use the gaps to distinguish exclusions from a model returning no events.
- **incomplete** exits with code 2 and retains partial results. Check gaps and issues for provider failures, budget exhaustion, rejected fields, long statements and malformed responses. Input errors exit with code 1.

Each source is keyed by file SHA-256. Offsets are zero-based Unicode character positions, with an exclusive end, in the decoded text or JSON content field. Each event includes its source statement, action, object, optional subject and platform. The verifier checks text and ordering. That cannot prove the model chose the correct grammatical roles. A statement can contain multiple events. Read the full passage and adjacent context before interpreting it. The order of statements does not establish event timing.

The reported_purpose label marks an infinitive such as “to export” so intended outcomes can be reviewed separately. Reported_activity also needs review. A generic “used” event may still include the intended outcome in its object. A telemetry candidate is a model suggestion based on an event family. A null value is an open question. Confirm connector semantics, field availability, continuity and known controls independently.

## Reproduce the development benchmark

```bash
.venv/bin/python scripts/benchmark-behaviors.py /path/to/enterprise-attack.json
```

The script uses 18 fixed Enterprise ATT&CK relationship IDs, removes citation markers and link markup, adds six synthetic negative controls and submits three Hecate feed items. It checks one predefined action fragment and target fragment in the same extracted event per description. The model never sees those labels. The source catalog used here has SHA-256 bdf1ce86a4e604214c5076d37ae4dcb322678afc528df8492e6fdc1b554f5da3.

The first run on this second sample recovered 9 of 18 target pairs. Bounded retries recovered 11. With constrained decoding the rerun recovered 14. None of the six controls produced an event. These are development results on a small, reused sample. They do not score every event, attribution or telemetry choice. Mixed statements and generic tool-use verbs remain weak points. Keep separate unseen reports for Phase 4.

Phase 2 will consume the reviewed behaviors to compose detection logic. The existing generate-pack command retains its separate deterministic behavior.
