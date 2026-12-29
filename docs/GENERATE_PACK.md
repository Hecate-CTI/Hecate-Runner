# Generate hunt packs from local intelligence

Use the paired Core and Runner builds. With the matching environment installed,
run these commands from the Runner directory or the extracted operator kit.

```bash
.venv/bin/hecate-runner generate-pack examples/reports report.zip --reports
.venv/bin/hecate-runner generate-pack examples/enterprise-briefs enterprise.zip --lab
.venv/bin/hecate-runner generate-pack examples/custom-briefs custom.zip
```

For custom inventory mappings, use [generate-pack with telemetry](COMPILE-HUNTS.md). It shares the pack writer and optional isolated lab. Its private review ZIP excludes pilot execution tools. The profile instructions below apply when no inventory is supplied.

## From reports

Pass a directory of local UTF-8 text reports or Hecate JSON feed items with a
string `content` field. Use `--reports` to select candidates from each file and
combine repeated selections. The example report exercises four behaviors.
For real data, point the command at an approved local input directory.

```bash
.venv/bin/hecate-runner generate-pack /path/to/approved-reports review.zip --reports --lab
```

Report mode reads only the top level, up to 1 MiB per file. It splits on newlines
and sentence boundaries, checks each passage independently and drops exact
duplicate sources by file hash. It skips passages outside 15–750 characters.
See `evidence.json` for source SHA-256s, passage numbers, passage hashes and
counts including unsupported passages. Keep the original records privately.
Review the surrounding paragraphs for negation, reversals, subject and context
that a sentence matcher may miss. A candidate records a proposed review scope.
It never establishes that a customer has seen the activity.

Without `--reports`, supply one behavior per .txt file up to 64 KiB.
Unsupported and duplicate briefs stop the whole batch. Either mode stops
if there are no candidates. No model provider runs in this command. The
separate `draft` workflow still has its own provider settings.

## Coverage and inputs

| Family | Example profile topics |
| --- | --- |
| Windows | Office child processes, scripts and DLLs in user folders, Defender disable events |
| Active Directory | Privileged group additions, unusual source IPv4 logons, replication rights, delegation |
| Microsoft 365 | External forwarding, Graph grants, security registration followed by risky sign-in, role grants |
| Recovery and ransomware | Disabled recovery services, repeated remote service installations, bursts of shared file changes |
| Linux | Eight file and process behaviors listed below |

A profile selects a reviewed scope. Compare the full generated query with the
report before using it. Ten enterprise profiles render EQL from Sigma.
AD-02, M365-03 and the three RANS profiles use native EQL. The last two RANS
hunts also require the grouping logic in the pilot. A match at the EQL stage
can be insufficient for a finding.

To generate a **new selector**, change the names or number in these fabricated
examples. Keep each as one statement. These forms are deliberately narrow.

```text
On Windows, ledger.exe spawned viewer.exe.
Active Directory: a member was added to the group with RID 1275.
Microsoft Graph: an application was granted permission Calendars.Read.
Windows: the backup service VaultAgent was disabled in the registry.
```

Use simple executable basenames, a decimal group RID, a dotted permission or
a simple service name. Review the executable path, full domain SID, actual
permission definition and service identity independently. A RID can repeat
across domains. The grant covers application permissions. Each new selector
gets its own pilot entry and isolated positive and negative controls.
The ZIP includes these literals. Treat it as sensitive.

## Validation

The enterprise examples have 555 synthetic events with expected event IDs,
ordered pairs and final group membership. The four custom examples add 52
synthetic events. Sigma cases are checked during generation. Use `--lab` to
execute EQL and verify the correlations. Native-only selectors remain
unexecuted without that step. Synthetic evidence does not establish production
accuracy, representative volume or connector compatibility.

Enterprise or mixed archives use the folder `Hecate-Review`. Linux-only archives
use `Hecate-Linux`. Run `python3 -IB pilot.py verify` inside the extracted folder.
Check the README, validation.json and each hunt's field requirements. The
starter scope has placeholders. AD-02 needs an approved local baseline.
Microsoft 365 requires normalized tenant-specific audit fields.

To measure how many enterprise candidates a local ATT&CK catalog yields, run
the following from the paired environment. No labels are passed to the matcher.

```bash
.venv/bin/python scripts/benchmark-pack-generation.py /path/to/enterprise-attack.json
```

Technique agreement measures label overlap, not detection accuracy. Most
descriptions do not contain enough detail for these specific profiles.

## Linux and source installation

Run these commands from the Runner checkout with the matching Hecate-Core
checkout beside it. Use Python 3.11.5+ and uv. The first command installs the
locked dependencies. Skip it when the paired environment is already installed.

```bash
uv sync --locked --dev
.venv/bin/hecate-runner generate-pack examples/linux-briefs review.zip
```

The command reads one UTF-8 brief per top-level `.txt` file. It makes no model
calls, submits no data to a SIEM and never overwrites an existing ZIP.
The eight examples exercise Pack 06. Copy a subset to select the hunts you want.

```bash
mkdir my-briefs
cp examples/linux-briefs/01.txt examples/linux-briefs/03.txt my-briefs/
.venv/bin/hecate-runner generate-pack my-briefs ssh-and-web.zip
```

## Write a new brief

For a known behavior, name Linux, a single ATT&CK technique, the event family
and action. See [the eight examples](../examples/linux-briefs/). Check the
generated paths in the query. A profile selects the whole set of supported
paths even when the brief mentions one example.

| ID | Technique | Profile |
| --- | --- | --- |
| LIN-01 | T1098.004 | SSH authorized key writes |
| LIN-02 | T1053.003 | Cron configuration and spool writes |
| LIN-03 | T1505.003 | Direct shell children of web services |
| LIN-04 | T1543.002 | Systemd unit and override writes |
| LIN-05 | T1548.003 | Sudoers policy writes |
| LIN-06 | T1546.004 | Shell startup file writes |
| LIN-07 | T1574.006 | System loader preload file writes |
| LIN-08 | T1685.006 | Active authentication and audit log deletions |

For a **new exact path** or **new direct executable pair**, use one statement
per file. These require a local Enterprise ATT&CK STIX catalog. Check it with
`.venv/bin/hecate-agent attack status`. If needed, `.venv/bin/hecate-agent attack update`
downloads a catalog separately. The generator never fetches it.

```bash
mkdir new-briefs
echo 'On Linux, /usr/sbin/example-worker spawned /bin/dash (T1059.004).' > new-briefs/worker.txt
echo 'On Linux, the file /etc/rc.local was modified (T1037.004).' > new-briefs/config.txt
echo 'On Linux, the file /var/log/example.log was deleted (T1685.006).' > new-briefs/log.txt
.venv/bin/hecate-runner generate-pack new-briefs new-hunts.zip
```

Equivalent compact forms are shown below. Use absolute, case-sensitive paths
with letters, digits, underscores, dots, slashes and hyphens only. File writes
cover both creation and change. Process events require both direct executables.

```text
Linux T1059.004 process start /usr/sbin/example-worker -> /bin/dash
Linux T1037.004 file write /etc/rc.local
Linux T1685.006 file deletion /var/log/example.log
```

These examples use fabricated events. The catalog check confirms the supplied
technique exists and covers Linux. An analyst must verify the mapping to the
reported behavior. Paths, queries and source hashes appear in the ZIP. Keep
sensitive material out of briefs. Retain original sourcing privately.

Unsupported, conflicting or duplicate briefs stop the batch. Keep files below
64 KiB. Use `hecate-runner draft --help` for broader investigation of unstructured
reports. That separate workflow can use configured model providers. This builder
supports only the behaviors and constrained inputs described here.

## Verify the Elastic query

For independent execution, run the same command with `--lab` and a new filename.
It needs Docker and the pinned Elasticsearch 8.17.4 image already present.
If your environment permits downloads, obtain the image once with the following
command. The generator itself uses `--pull=never`.

```bash
docker pull docker.elastic.co/elasticsearch/elasticsearch@sha256:413d8df69823e9f41f6008f025fcbaf31a5849ab9c74894731d7ded65543cd56
.venv/bin/hecate-runner generate-pack examples/linux-briefs lab.zip --lab
python3 -m zipfile -e lab.zip lab-output
cd lab-output/Hecate-Linux
python3 -IB pilot.py verify
```

Core generates Sigma and translates it to Elastic EQL. Runner checks the
Sigma selection against synthetic positive and negative events in the requested
host, OS and event family. The optional lab executes the EQL against a local
container with networking disabled, checks exact event IDs and removes the
container and its anonymous volumes. A failure stops the build. Inspect
`validation.json` for the results. Without the lab, Elastic remains pending.

The archive includes hunt guides, field requirements, false positive guidance,
queries, a checksum manifest and the standalone read-only pilot. Keep the ZIP
digest from the build output separately. Follow its README for scope approval
and target validation. Synthetic matches alone cannot establish customer data
quality or production readiness. No rule is deployed by generation.
