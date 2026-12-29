"""Integration check for the two fictional development reports only."""

import hashlib
import json
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path
from zipfile import ZipFile

from hecate_agent.core.sigma_evaluator import SigmaEvaluator
from sigma.collection import SigmaCollection

from hecate_runner.pack_lab import _create_index, _node, _request

if not __debug__ or len(sys.argv) != 3:
    raise SystemExit("Run with assertions enabled and both development review ZIPs")

rows = {}


def add(label, dataset, t=0, **data):
    scope = "organization.id" if dataset == "workspace.audit" else "host.id"
    rows[label] = {
        "@timestamp": (datetime(2026, 1, 1, tzinfo=UTC) + timedelta(seconds=t)).isoformat(),
        "event.category": "test",
        "event.dataset": dataset,
        scope: "lab-a",
        **data,
    }


for label, parent, child, os in [
    ("p", "gallery.exe", "canvas.exe", "windows"),
    ("wrong-parent", "other.exe", "canvas.exe", "windows"),
    ("wrong-child", "gallery.exe", "other.exe", "windows"),
    ("wrong-os", "gallery.exe", "canvas.exe", "linux"),
    ("outside", "gallery.exe", "canvas.exe", "windows"),
]:
    add(
        label,
        "endpoint.process",
        **{
            "event.type": "start",
            "host.os.type": os,
            "process.parent.name": parent,
            "process.name": child,
            "host.id": "lab-b" if label == "outside" else "lab-a",
        },
    )
for label, action, path in [
    ("file", "write", "daily.csv"),
    ("other-path", "write", "weekly.csv"),
    ("other-action", "delete", "daily.csv"),
]:
    add(
        label,
        "endpoint.file",
        **{"event.action": action, "file.path": "/srv/reports/" + path, "host.os.type": "linux"},
    )
for label, medium in [("copy", "removable"), ("local", "fixed")]:
    add(
        label,
        "device.audit",
        **{"event.action": "copy", "device.type": medium, "file.type": "document"},
    )


def audit(name, t, user, action, target, org="lab-a"):
    add(
        name,
        "workspace.audit",
        t,
        **{
            "event.action": action,
            "user.id": user,
            "resource.type": target,
            "organization.id": org,
        },
    )


for label, start, end, actor, other, org in [
    ("match", 1, 300, "a", "a", "lab-a"),
    ("diff", 10, 20, "b", "c", "lab-a"),
    ("reverse", 45, 41, "d", "d", "lab-a"),
    ("late", 50, 351, "e", "e", "lab-a"),
    ("external", 60, 62, "f", "f", "lab-b"),
    ("empty", 70, 72, "", "", "lab-a"),
]:
    audit(label + "-1", start, actor, "export", "directory")
    audit(label + "-2", end, other, "delete", "dashboard", org)
audit("rename", 90, "j", "rename", "folder")
audit("revoke", 100, "k", "revoke", "link")
audit("wrong-target", 91, "a", "delete", "folder")
expected = {
    "start": ["p"],
    "write": ["file"],
    "copy": ["copy"],
    "rename": ["rename"],
    "revoke": ["revoke"],
    "export": [x + "-1" for x in ("match", "diff", "reverse", "late", "external", "empty")],
    "delete": [x + "-2" for x in ("match", "diff", "reverse", "late", "empty")],
    "export then delete": [["match-1", "match-2"]],
}
inv = json.loads(Path("examples/composition/telemetry.json").read_text())
mapping = {k: {"type": v} for s in inv["streams"] for k, v in s["fields"].items()}
mapping["event.category"] = {"type": "keyword"}
results = []
with _node() as cid:
    _create_index(cid, "composed", mapping)
    raw = "".join(
        json.dumps({"create": {"_index": "composed", "_id": k}}) + "\n" + json.dumps(v) + "\n"
        for k, v in rows.items()
    )
    load = _request(cid, "_bulk?refresh=true", raw)
    assert load["errors"] is False and len(load["items"]) == len(rows), load
    for path in sys.argv[1:]:
        with ZipFile(path) as z:
            for rule in json.loads(z.read("composition.json"))["candidates"]:
                name = rule["title"].split(" · ")[1]
                base = "hunts/" + rule["id"] + "/rule."
                query = z.read(base + "eql").decode().strip()
                assert query == rule["eql"]
                scope = rule["scope_field"]
                res = _request(
                    cid,
                    "composed/_eql/search",
                    json.dumps(
                        {"query": query, "filter": {"term": {scope: "lab-a"}}, "size": 1000}
                    ),
                )
                assert (
                    res["is_partial"] is False
                    and res["is_running"] is False
                    and not any(res.get(x) for x in ("timed_out", "shard_failures", "error"))
                ), res
                hits = res["hits"]
                if rule["join_fields"]:
                    got = [[e["_id"] for e in pair["events"]] for pair in hits["sequences"]]
                else:
                    got = [e["_id"] for e in hits["events"]]
                    sigma = z.read(base + "yml").decode()
                    assert len(SigmaCollection.from_yaml(sigma).rules) == 1
                    evaluator = SigmaEvaluator(sigma)
                    assert not evaluator.errors
                    matches = [
                        k
                        for k, r in rows.items()
                        if r.get(scope) == "lab-a" and evaluator.matches(r)
                    ]
                    assert sorted(matches) == sorted(expected[name]), matches
                assert sorted(got) == sorted(expected[name]) and hits["total"] == {
                    "value": len(got),
                    "relation": "eq",
                }, (name, got, hits["total"])
                results.append(
                    {
                        "id": rule["id"],
                        "name": name,
                        "hits": got,
                        "eql_sha256": hashlib.sha256(query.encode()).hexdigest(),
                    }
                )
assert sorted(r["name"] for r in results) == sorted([*expected, "export"])
print(json.dumps({"synthetic_rows": len(rows), "elastic": "8.17.4", "checks": results}, indent=2))
