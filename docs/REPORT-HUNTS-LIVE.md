# Check approved report hunts against Elastic logs

Use this when you want to know whether a reviewed query finds activity in your own logs. Start with one hunt and one day. A match is a lead for an analyst. A quiet result describes only the window and data you searched.

## Prepare the workspace

Use the [private workspace you selected during setup](ONBOARDING.md). Follow [report hunt review](REPORT-HUNTS.md#record-the-analyst-decision) first. The hunt must be active and approved, with a verified quote, a report digest, an unchanged query and a passed lab run. Check the saved lab warnings. A query can pass a lab check without having positive and negative test events.

Report mode uses the same per-hunt checks as report-pack. It runs the saved EQL only. It does not generate or rewrite hunts, call a model, approve a decision, deploy rules or update the deployment backtest cache.

## Ask for a read-only API key

Give the Elastic administrator the smallest set of index, data stream or alias names that contains the required logs. Ask them to create a short-lived key with only the `read` index privilege on those names. Use a separate key per environment. Keep credentials in a secret manager.

An authorized key owner can use this example in Kibana Dev Tools. Replace the example name with an approved data source. This is a one-time administrative action outside Runner. The owner needs permission to manage their own keys and read the target. The new key needs no cluster privileges.

```json
POST /_security/api_key
{
  "name": "hecate-report-review",
  "expiration": "8h",
  "role_descriptors": {
    "hunt_reader": {
      "cluster": [],
      "indices": [
        {"names": ["logs-endpoint.events.process-team"], "privileges": ["read"]}
      ]
    }
  }
}
```

Treat the response as secret. Use its `encoded` value alone. Runner adds the authorization prefix. Revoke the key when done. Never give Runner the administrator's credentials or a key with write or deployment rights. Elastic documents [key creation](https://www.elastic.co/guide/en/elasticsearch/reference/8.17/security-api-create-api-key.html), [field capabilities](https://www.elastic.co/guide/en/elasticsearch/reference/8.17/search-field-caps.html) and [EQL reads](https://www.elastic.co/guide/en/elasticsearch/reference/8.17/eql-search-api.html).

## Run one hunt

In Bash, use a private terminal with command tracing off. Set the workspace and Elasticsearch endpoint for your environment. Use the Elasticsearch origin without a path, embedded credentials or query parameters. Keep certificate verification enabled. Set `ELASTIC_CA_CERT` to a trusted PEM file if your service uses a private CA. Use HTTPS for remote systems. Local labs can use HTTP with `localhost`, `127.0.0.1` or `[::1]`. The index setting accepts remote clusters such as `east:logs-*` and exclusions such as `logs-*,-logs-test-*`.

```bash
export HECATE_WORKSPACE="$HOME/hecate-private"
export ELASTIC_URL="https://search.example.org:9200"
export ELASTIC_INDEX="logs-endpoint.events.process-team"
read -rs -p 'Encoded read-only key: ' ELASTIC_API_KEY
printf '\n'
export ELASTIC_API_KEY
hecate-runner backtest H-0001 --report-hunts --live --days 1 --timeout 30 --max-results 200 --max-daily-hits 25
unset ELASTIC_API_KEY
```

Replace the ID with one from your workspace. To run several, use `H-0001,H-0002` or `all` for directories with a generated query record. Add `--show-events` only in a private terminal to see selected event fields from up to three matches per hunt, grouped by sequence. Leave that option off when sharing your screen. The preview can include host and account names. Raw messages, command lines and authentication fields are excluded.

## What a run checks

Runner works on one hunt at a time. Each hunt uses a fixed UTC window ending when that hunt starts.

1. Runner asks `_field_caps` about the named fields, timestamp and any implied event category. It checks searchability and the types used by the report lab. It requests at most 256 explicit fields. A mapping does not guarantee that every event has a value.
2. A size-zero `_search` checks for each required positive event kind, up to 32 steps. For example, a process followed by a file requires both kinds of telemetry. The probe uses the category and supported event selectors such as type, dataset and code. It leaves out detection values such as a suspicious filename. An unscoped `any` query can be refused when Runner cannot identify its data source. Unsupported constructs such as pipes or comments can also prevent a reliable check.
3. Runner sends the reviewed query to `_eql/search`. It counts a sequence once, even if several events matched. Host and account counts are distinct participants across returned matches. Runner groups hosts by ID when available and otherwise by name. It counts each user ID separately per host because different machines can reuse an ID. This can count a shared account more than once. Without a user ID or host, Runner uses the account name if present. A bare user ID without a host or name is left out. Event previews prefer names when available.

Only these three read endpoints are allowed. The default window is seven days, subject to `HECATE_RUNNER_MAX_QUERY_TIME_RANGE_DAYS` (default 7). The default result limit is 200 or the configured maximum if lower. `HECATE_RUNNER_MAX_QUERY_LIMIT` defaults to 1,000. Each request has an HTTP timeout of 30 seconds by default, adjustable from 1 to 60. This limits client waiting during network operations. Elasticsearch may still be working after a timeout. Runner sends no cancellation requests. Check with the administrator before retrying an expensive search.

## Read the results

| Result | Meaning and next step |
| --- | --- |
| cannot run | A review, configuration, index, field or query-scope check failed. Elastic can also report a missing index or unmapped query fields during the search. Check the reason, the saved evidence and the selected index. |
| no data | A required event kind was absent in the window. Check collection, permissions and dates. |
| no matches | The required event kinds were present and the completed search returned zero matches. Check the scope before drawing conclusions. |
| matches | Review the matched activity. Compare host and account counts with expected use. |
| too noisy | The matches found already exceed the daily average threshold, 25 by default. This applies even when the search reaches the result limit. Investigate routine activity before tuning. |
| incomplete | The search timed out, was partial or reached the result limit with an average at or below the daily threshold. Try a smaller window. |
| error | A request or response failed. Check access, TLS, connectivity and Elastic health. HTTP 403 can mean the key cannot read the selected index. |

For either capped result, `matches>=7` means Runner found at least seven matches. The actual count may be higher. Host and account counts cover only the matches returned.

The command exits zero when every hunt reports matches or no matches. Other outcomes need attention. Runner prints the name of a new JSON file under `.hecate/report-backtests/` inside the workspace. It contains the per-hunt decisions, verified digests where available, time windows, limits and summary counts. It never stores event previews or API keys. Files are created with owner-only permissions on POSIX. Keep the workspace private and out of source control. No field lists, logs, results or other client data are sent to a model.
