"""Measure enterprise candidate selection against local ATT&CK procedure text.

Reads an existing enterprise-attack.json and prints aggregate results. Only
the procedure description enters the generator. Never sends a report or
includes source passages in the output.
"""

from __future__ import annotations

import argparse
import hashlib
import json
from collections import Counter
from pathlib import Path
from typing import Any

from hecate_agent.agents.llm.sigma.enterprise import enterprise_rule


def benchmark(path: Path) -> dict[str, Any]:
    raw = path.read_bytes()
    objects = [
        x
        for x in json.loads(raw)["objects"]
        if not (x.get("revoked") or x.get("x_mitre_deprecated"))
    ]
    techniques = {
        x["id"]: x["external_references"][0]["external_id"]
        for x in objects
        if x["type"] == "attack-pattern"
    }
    total = 0
    matches: Counter[str] = Counter()
    other: Counter[str] = Counter()
    for obj in objects:
        if (
            obj.get("relationship_type") != "uses"
            or obj.get("target_ref") not in techniques
            or not obj.get("description")
        ):
            continue
        total += 1
        rule = enterprise_rule(obj["description"])
        if rule:
            label = techniques[obj["target_ref"]]
            counts = matches if label in rule.techniques else other
            counts[rule.profile] += 1
    if not total:
        raise ValueError("No ATT&CK procedure descriptions")
    return {
        "source_sha256": hashlib.sha256(raw).hexdigest(),
        "procedures": total,
        "same_technique": dict(matches),
        "other_technique": dict(other),
        "abstentions": total - matches.total() - other.total(),
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("catalog", type=Path)
    print(json.dumps(benchmark(parser.parse_args().catalog), indent=2, sort_keys=True))
