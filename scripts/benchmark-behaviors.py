"""Replay a small, fixed set of local ATT&CK descriptions. Never send labels to the model."""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
import tempfile
from pathlib import Path


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("catalog", type=Path)
    args = parser.parse_args()
    fixture = Path(__file__).resolve().parents[1] / "tests/fixtures/behavior-cases.json"
    benchmark = json.loads(fixture.read_text())
    items = {
        x["id"]: x["description"]
        for x in json.loads(args.catalog.read_bytes())["objects"]
        if x.get("type") == "relationship" and x.get("description")
    }
    descriptions = []
    for case in benchmark["cases"]:
        key = case["relationship"]
        if key not in items:
            raise SystemExit(
                f"Missing fixture relationship {key}. Check the local catalog version."
            )
        raw = re.sub(r"\(Citation:[^)]*\)", "", items[key])
        descriptions.append(
            re.sub(r"\[([^\]]+)\]\(https://attack.mitre.org/[^)]+\)", r"\1", raw).strip()
        )
    controls = benchmark["controls"]
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        output = root / "result.json"
        for i in range(3):
            group = descriptions[6 * i : 6 * i + 6] + controls[2 * i : 2 * i + 2]
            (root / f"cti-{i}.json").write_text(json.dumps({"content": "\n".join(group)}))
        r = subprocess.run(
            [sys.executable, "-m", "hecate_runner", "extract-behaviors", str(root), str(output)],
            check=False,
        )
        if r.returncode not in (0, 2) or not output.is_file():
            raise SystemExit("Extraction failed")
        result = json.loads(output.read_bytes())
    events = [e for s in result["sources"].values() for e in s["events"]]
    matches = 0
    for text, case in zip(descriptions, benchmark["cases"], strict=True):
        hits = [
            e
            for e in events
            if e["evidence"] in text
            and case["action_fragment"] in e["action"].lower()
            and case["target_fragment"] in e["object"].lower()
        ]
        if hits:
            matches += 1
        else:
            print("Miss", case["relationship"])
    negatives = sum(e["evidence"] in controls for e in events)
    print(
        f"{matches}/{len(descriptions)} target pairs recovered. {negatives} events from {len(controls)} negative controls."
    )
    if negatives or result["status"] != "review":
        raise SystemExit(2)


if __name__ == "__main__":
    main()
