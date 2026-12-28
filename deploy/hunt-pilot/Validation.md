# Pilot qualification · 28 December 2026

All five packs ran against a disposable Elasticsearch 8.17.4 cluster over loopback HTTPS using a restricted reader. The Linux user timer produced the same evidence references as the supervised command. The test compared every group with expected event IDs, then removed the timer and service. No customer system was contacted.

The rehearsal used five separate synthetic indices, a two-hour search window and zero test ingestion delay. It changed the fictional AD account and approved source to a second synthetic baseline. Source filenames, mappings and timestamps were adapted for replay. The tests exercise this local pilot client. They do not validate a customer connector, production scheduling or alert precision.

| Hunt | Selected events or sequences | Review leads |
| --- | ---: | ---: |
| WIN-01 | 9 | 9 |
| WIN-02 | 9 | 9 |
| WIN-03 | 8 | 8 |
| WIN-04 | 5 | 5 |
| AD-01 | 6 | 6 |
| AD-02 | 3 | 3 |
| AD-03 | 4 | 4 |
| AD-04 | 4 | 4 |
| CRED-01 | 4 | 4 |
| CRED-02 | 4 | 4 |
| CRED-03 | 4 | 4 |
| CRED-04 | 4 | 4 |
| M365-01 | 4 | 4 |
| M365-02 | 4 | 4 |
| M365-03 | 3 | 3 |
| M365-04 | 4 | 4 |
| RANS-01 | 3 | 3 |
| RANS-02 | 8 | 2 |
| RANS-03 | 203 | 2 |

The 658 input records produced 86 review leads across 19 hunts. Counts include planned maintenance and other legitimate activities. Some events match more than one hunt. Neither lead counts nor the share of synthetic matches measures customer risk.

## Before expanding scope

1. Verify the source owner, access boundaries and a representative event for each input.
2. Replay an approved benign control and a known matching example. Record event references privately.
3. Confirm the analyst can explain the evidence, handle the projected volume and identify gaps.
4. Record an individual decision per hunt in the workbook. A successful synthetic test does not authorize customer access or production activation.

## Reference material

[Elastic EQL API](https://www.elastic.co/guide/en/elasticsearch/reference/8.17/eql-search-api.html) · [Privilege inspection](https://www.elastic.co/guide/en/elasticsearch/reference/8.17/security-api-has-privileges.html) · [Field capabilities](https://www.elastic.co/guide/en/elasticsearch/reference/8.17/search-field-caps.html)
