"""Summarize one approved pilot revision locally, without customer identifiers."""

import argparse
import sys
from collections import defaultdict
from datetime import UTC, datetime, timedelta
from html import escape
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))
from pilot import PilotError, load, plan, private, require, stamp  # noqa: E402


def summarize(site):
    data, token = plan(site)
    history = site / "reports"
    private(history, True)
    seen = defaultdict(set)
    holds = defaultdict(int)
    runs = []
    for path in sorted(history.glob("*-" + token[:12] + ".json")):
        private(path)
        r = load(path)
        require(
            r["plan_sha256"] == token and r["results"].keys() == data["hunts"].keys(),
            "Unexpected history record",
        )
        runs.append(r["checked_at"])
        for code, row in r["results"].items():
            if row["state"] == "inconclusive":
                holds[code] += 1
            else:
                seen[code].update(x["finding_id"] for x in row["findings"])
    require(runs, "No results for this exact plan")
    stale = datetime.now(UTC) - stamp(runs[-1]) > timedelta(minutes=15)
    lines = []
    for code, spec in data["hunts"].items():
        last = r["results"][code]
        group = last["state"]
        lines.append(
            f"<tr><td>{escape(code)}</td><td>{escape(spec['title'])}</td><td>{len(seen[code])}</td><td>{holds[code]}</td><td>{escape(group)}</td></tr>"
        )
    text = f"""<!doctype html><html lang="en"><meta charset="utf-8">
<title>Hecate | Analyst review</title>
<style>
body{{font:16px/1.45 system-ui;color:#153346;margin:4% auto;max-width:1050px;padding:0 20px}}
h1{{font-size:30px;margin:0}}h2{{font-size:18px}}table{{border-collapse:collapse;width:100%}}td,th{{padding:10px;text-align:left;border-bottom:1px solid #ccd9dc}}
th{{background:#12354f;color:white}}td:first-child{{white-space:nowrap;font-weight:bold}}tr:nth-child(even){{background:#f0f6f7}}
@media print{{tr{{break-inside:avoid}}body{{font-size:11px}}}}
</style>
<p>HECATE &nbsp; / &nbsp; SUPERVISED HUNTING &nbsp; / &nbsp; {escape(token[:12])}</p>
<h1>Analyst review</h1>
<p>{len(runs)} recorded runs · Last check {escape(runs[-1])} · Generated {datetime.now(UTC).isoformat(timespec="seconds")}</p>
<h2>{"Historical snapshot. Check timer status and authorization before reuse." if stale else "Snapshot of recorded runs. Check scheduler health separately."}</h2>
<table><thead><tr><th>ID</th><th>Hunt</th><th>Distinct leads</th><th>Inconclusive runs</th><th>Last state</th></tr></thead>
<tbody>{"".join(lines)}</tbody></table>
<p>Counts combine identical sets of evidence references for each hunt. Overlapping groups may describe the same incident. Quiet means no hits in the completed search. An inconclusive run leaves a coverage gap. Review maintenance records and corroborating activity before escalation.</p>
<p>Runs that stopped before writing a report are absent. Compare the recorded times with the timer log.</p></html>"""
    return text


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--site", type=Path, required=True)
    a = p.parse_args()
    try:
        print(summarize(a.site.resolve()))
    except (PilotError, KeyError, ValueError, OSError, TypeError):
        sys.exit("HOLD Verify the site, approved plan and private result files")
