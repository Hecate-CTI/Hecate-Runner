# Generate a Linux hunt pack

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
does not autonomously interpret arbitrary reports or generate other platforms.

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
