"""Read-only delivery of pinned Hecate EQL hunts. Python 3.11+."""

import argparse
import fcntl
import hashlib
import http.client
import ipaddress
import json
import os
import re
import ssl
import stat
import sys
import tempfile
from datetime import UTC, datetime, timedelta
from pathlib import Path
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))
from correlation import at, complete, field, ref, review  # noqa: E402


class PilotError(Exception):
    """A pilot cannot establish coverage or safe execution."""


def require(ok, message):
    if not ok:
        raise PilotError(message)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def render(data):
    return json.dumps(data, sort_keys=True, indent=2, allow_nan=False) + "\n"


def stamp(s):
    t = datetime.fromisoformat(s)
    require(t.tzinfo and not t.utcoffset(), "UTC timestamps required")
    return t


def load(path):
    def unique(pairs):
        require(len(dict(pairs)) == len(pairs), "Duplicate key")
        return dict(pairs)

    return json.loads(path.read_bytes(), object_pairs_hook=unique)


def write(path, obj):
    with tempfile.NamedTemporaryFile("w", dir=path.parent, delete=False) as handle:
        handle.write(render(obj))
        handle.flush()
        os.fsync(handle.fileno())
    os.replace(handle.name, path)


def identifier(x):
    return (
        isinstance(x, str)
        and re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_@.:+-]{0,127}", x)
        and not x.upper().startswith(("REPLACE", "EXAMPLE", "TBD"))
    )


def private(path, folder=False):
    s = path.lstat()
    require(
        (stat.S_ISDIR if folder else stat.S_ISREG)(s.st_mode)
        and s.st_uid == os.getuid()
        and s.st_mode & 0o077 == 0,
        "Use a private site directory (0700) and regular files (0600) owned by this operator",
    )


def verify():
    manifest = load(ROOT / "manifest.json")
    mandatory = {"pilot.py", "correlation.py", "schedule.py", "catalog.json", "task_fields.py"}
    mandatory.update(f"hunts/{code}/rule.eql" for code in load(ROOT / "catalog.json"))
    require(mandatory <= manifest.keys(), "Incomplete package manifest")
    for name, sha in manifest.items():
        p = ROOT / name
        require(
            not p.is_symlink()
            and p.resolve().is_relative_to(ROOT)
            and "sha256:" + digest(p.read_bytes()) == sha,
            "Bundle integrity check failed",
        )
    return digest(render(manifest).encode())


def baseline(query, ad):
    require(
        set(ad) == {"sid", "approved_ipv4"},
        "AD-02 needs a single SID and its own approved IPv4 list",
    )
    sid = ad["sid"]
    require(
        re.fullmatch(r"S-1-5-21-(?:[0-9]{1,10}-){3}[0-9]{1,10}", sid)
        and sid != "S-1-5-21-101-202-303-1110",
        "Use a verified domain SID",
    )
    ips = ad["approved_ipv4"]
    require(
        isinstance(ips, list) and 1 <= len(ips) <= 100,
        "Supply an approved IPv4 baseline",
    )
    for ip in ips:
        addr = ipaddress.IPv4Address(ip)
        require(
            str(addr) == ip
            and not (
                addr.is_loopback or addr.is_unspecified or addr.is_multicast or addr.is_reserved
            )
            and ip != "192.0.2.10",
            "Invalid approved source",
        )
    return query.replace("__IDENTITY__", json.dumps(sid)).replace(
        "__SOURCES__", ", ".join(map(json.dumps, ips))
    )


def plan(site):
    bundle = verify()
    private(site, True)
    private(site / "scope.json")
    cfg = load(site / "scope.json")
    keys = {
        "engagement",
        "authorization",
        "endpoint",
        "from",
        "until",
        "delay_minutes",
        "window_minutes",
        "hunts",
    }
    require(
        set(cfg) == keys and all(identifier(cfg[k]) for k in ["engagement", "authorization"]),
        "Supply an engagement ID, approval reference and only documented settings",
    )
    url = urlsplit(cfg["endpoint"])
    require(
        url.scheme == "https"
        and url.hostname
        and not url.hostname.endswith(".invalid")
        and not any(c.isspace() for c in cfg["endpoint"])
        and url.port != 0
        and not url.username
        and not url.password
        and not url.path.strip("/")
        and not url.query
        and not url.fragment
        and "@" not in url.netloc,
        "Use a bare HTTPS endpoint without credentials",
    )
    start = stamp(cfg["from"])
    end = stamp(cfg["until"])
    require(start < end, "Invalid authorization interval")
    require(
        type(cfg["delay_minutes"]) is int and 0 <= cfg["delay_minutes"] <= 120,
        "Delay must be 0-120 minutes",
    )
    window = cfg["window_minutes"]
    require(type(window) is int and 10 <= window <= 1440, "Window must be 10-1440 minutes")
    catalog = load(ROOT / "catalog.json")
    targets = cfg["hunts"]
    require(
        isinstance(targets, dict) and targets and targets.keys() <= catalog.keys(),
        "Select known hunt IDs",
    )
    queries = {}
    for code, target in targets.items():
        key = "organization.id" if code.startswith("M365") else "host.id"
        require(
            set(target) == ({"index", key, "baseline"} if code == "AD-02" else {"index", key}),
            "Provide an exact index and the correct scope field for " + code,
        )
        idx = target["index"]
        require(
            re.fullmatch("[a-z0-9][a-z0-9._-]{0,254}", idx)
            and not idx.startswith(("replace", "example")),
            "Specify one exact lowercase index or data stream",
        )
        values = target[key]
        require(
            isinstance(values, list)
            and 1 <= len(values) <= 500
            and all(identifier(x) for x in values)
            and len(values) == len(set(values)),
            "Provide unique authorized IDs for " + code,
        )
        if key == "organization.id":
            require(len(values) == 1, "Scope Microsoft 365 to one organization")
        if code == "RANS-02":
            require(
                len(values) >= 2 and window >= 45,
                "RANS-02 needs two destinations and at least 45 minutes",
            )
        if code == "M365-03":
            require(window >= 35, "M365-03 needs at least 35 minutes")
        query = (ROOT / "hunts" / code / "rule.eql").read_text().strip()
        if code == "AD-02":
            query = baseline(query, target["baseline"])
        queries[code] = {
            "query": query,
            "scope": key,
            "fields": catalog[code]["fields"],
            "title": catalog[code]["title"],
        }
    require(
        len({v["organization.id"][0] for v in targets.values() if "organization.id" in v}) <= 1,
        "One tenant per site",
    )
    pem = site / "ca.pem"
    plan_data = {
        "scope": cfg,
        "bundle": bundle,
        "ca": digest(pem.read_bytes()) if pem.exists() else "system",
        "hunts": queries,
    }
    return plan_data, digest(render(plan_data).encode())


def valid_now(cfg):
    require(
        stamp(cfg["from"]) <= datetime.now(UTC) < stamp(cfg["until"]),
        "Outside approved time window",
    )


class Reader:
    def __init__(self, site, cfg):
        self.cfg = cfg
        keyfile = site / "api-key"
        private(keyfile)
        self.key = keyfile.read_text().strip()
        require(re.fullmatch(r"[A-Za-z0-9_+/=-]{16,2048}", self.key), "Invalid key file")
        self.url = urlsplit(cfg["endpoint"])
        pem = site / "ca.pem"
        self.context = ssl.create_default_context(cafile=str(pem) if pem.exists() else None)

    def post(self, path, body):
        valid_now(self.cfg)
        c = http.client.HTTPSConnection(
            self.url.hostname, self.url.port or 443, context=self.context, timeout=30
        )
        try:
            c.request(
                "POST",
                path,
                body=json.dumps(body).encode(),
                headers={
                    "Authorization": "ApiKey " + self.key,
                    "Content-Type": "application/json",
                },
            )
            r = c.getresponse()
            require(
                r.status == 200,
                "HTTP " + str(r.status) + " at " + path.rsplit("/", 1)[-1].split("?")[0],
            )
            data = r.read(16 * 1024 * 1024 + 1)
            require(len(data) <= 16 * 1024 * 1024, "Response too large. Narrow scope")
            return json.loads(data)
        finally:
            c.close()

    def check(self, index, fields):
        allowed = ["read", "view_index_metadata"]
        forbidden = [
            "write",
            "index",
            "create",
            "create_doc",
            "delete",
            "delete_index",
            "create_index",
            "manage",
            "auto_configure",
            "maintenance",
        ]
        role = self.post(
            "/_security/user/_has_privileges",
            {
                "cluster": ["all", "manage", "manage_security"],
                "index": [{"names": [index], "privileges": allowed + forbidden}],
            },
        )
        perms = role["index"][index]
        require(
            all(perms[p] is True for p in allowed)
            and all(perms[p] is False for p in forbidden)
            and all(role["cluster"][p] is False for p in ("all", "manage", "manage_security")),
            "Reader missing access or has elevated privileges",
        )
        caps = self.post(
            "/" + index + "/_field_caps?include_unmapped=true",
            {"fields": sorted(fields)},
        )["fields"]
        for name in fields:
            types = caps.get(name, {})
            valid = {"@timestamp": {"date", "date_nanos"}, "source.ip": {"ip"}}.get(
                name, {"keyword", "constant_keyword", "wildcard"}
            )
            require(
                len(types) == 1
                and set(types) <= valid
                and all(
                    t.get("searchable") and not t.get("non_searchable_indices")
                    for t in types.values()
                ),
                "Missing, conflicting or incompatible mapping for " + name,
            )


def filters(target, key, start, end):
    return [
        {"terms": {key: target[key]}},
        {"range": {"@timestamp": {"gte": start.isoformat(), "lt": end.isoformat()}}},
    ]


def coverage(client, target, spec, start, end):
    key = spec["scope"]
    body = {
        "size": 0,
        "track_total_hits": True,
        "query": {"bool": {"filter": filters(target, key, start, end)}},
        "aggs": {
            "presence": {
                "filters": {
                    "filters": {name: {"exists": {"field": name}} for name in spec["fields"]}
                }
            }
        },
    }
    r = client.post("/" + target["index"] + "/_search?allow_partial_search_results=false", body)
    require(
        r["timed_out"] is False and r["_shards"]["failed"] == 0,
        "Source check incomplete",
    )
    buckets = r["aggregations"]["presence"]["buckets"]
    absent = [name for name in spec["fields"] if not buckets[name]["doc_count"]]
    require(not absent, "No scoped examples for " + ", ".join(absent))
    return r["hits"]["total"]["value"]


def evaluate(code, spec, target, start, end, result):
    seq = code in {"M365-03", "RANS-02"}
    require(
        result.get("is_partial") is False and result.get("is_running") is False,
        "EQL completion unconfirmed",
    )
    require(isinstance(result.get("hits"), dict), "Missing EQL hits")
    kind = "sequences" if seq else "events"
    if result["hits"].get("total") == {"value": 0, "relation": "eq"}:
        result["hits"].setdefault(kind, [])
    rows = complete(result, kind)
    groups = []
    for row in rows:
        events = row["events"] if seq else [row]
        require(len(events) == (2 if seq else 1), "Unexpected sequence length")
        for item in events:
            item["_source"] = {
                name: values[0]
                for name, values in item["fields"].items()
                if isinstance(values, list) and len(values) == 1
            }
            require(
                field(item, spec["scope"]) in target[spec["scope"]] and start <= at(item) < end,
                "Event scope mismatch",
            )
        if code == "M365-03":
            a, b = events
            require(
                field(a, "user.id") == field(b, "user.id")
                and timedelta(0) < at(b) - at(a) <= timedelta(minutes=30),
                "Ambiguous identity or sequence",
            )
        if code == "RANS-02":
            a, b = events
            for k in ["UserSid", "LogonId"]:
                require(
                    field(a, "winlog.event_data.Target" + k)
                    == field(b, "winlog.event_data.Subject" + k),
                    "Mismatched session",
                )
        groups.append({"evidence": [ref(ev) for ev in events], "time": at(events[-1]).isoformat()})
    if code.startswith("RANS-"):
        groups = review(int(code[-1]), result)
    for hit in groups:
        hit["finding_id"] = digest(render([code, hit["evidence"]]).encode())
    return len(rows), groups


def run(site, data, token, probe):
    cfg = data["scope"]
    valid_now(cfg)
    latest = datetime.now(UTC).replace(microsecond=0)
    end = latest - timedelta(minutes=cfg["delay_minutes"])
    start = max(stamp(cfg["from"]), end - timedelta(minutes=cfg["window_minutes"]))
    require(end > start, "Waiting for ingestion delay")
    client = Reader(site, cfg)
    results = {}
    checked = {}
    for code, spec in data["hunts"].items():
        target = cfg["hunts"][code]
        index = target["index"]
        try:
            fields = set(spec["fields"])
            if not fields <= checked.get(index, set()):
                client.check(index, fields)
                checked.setdefault(index, set()).update(fields)
            # Probe only the authorized window. An empty input is inconclusive.
            coverage_start = max(stamp(cfg["from"]), end - timedelta(hours=24))
            count = coverage(client, target, spec, coverage_start, end)
            item = {
                "state": "preflight",
                "coverage_from": coverage_start.isoformat(),
                "source_records": count,
            }
            if not probe:
                key = spec["scope"]
                minimum = {"RANS-02": 40, "RANS-03": 1, "M365-03": 30}.get(code, 0)
                require(
                    end - start >= timedelta(minutes=minimum),
                    "Insufficient approved time for correlation",
                )
                req = {
                    "query": spec["query"],
                    "filter": {"bool": {"filter": filters(target, key, start, end)}},
                    "size": 1000,
                    "wait_for_completion_timeout": "25s",
                    "keep_on_completion": False,
                    "fields": sorted(
                        set(spec["fields"])
                        if code.startswith("RANS-")
                        else (
                            {key, "@timestamp", "user.id"}
                            if code == "M365-03"
                            else {key, "@timestamp"}
                        )
                    ),
                }
                prefix = (
                    "hits.sequences.events." if code in {"RANS-02", "M365-03"} else "hits.events."
                )
                masks = [
                    "is_partial",
                    "is_running",
                    "timed_out",
                    "shard_failures",
                    "error",
                    "hits.total",
                    prefix + "_id",
                    prefix + "_index",
                ]
                masks.append(prefix + "fields")
                reply = client.post(
                    "/" + index + "/_eql/search?filter_path=" + ",".join(masks), req
                )
                hits, findings = evaluate(code, spec, target, start, end, reply)
                item.update(
                    state="review" if findings else "quiet",
                    selected=hits,
                    findings=findings,
                )
            results[code] = item
        except (
            KeyError,
            ValueError,
            TypeError,
            OSError,
            http.client.HTTPException,
            PilotError,
        ) as exc:
            reason = (
                str(exc)
                if isinstance(exc, PilotError)
                else "Invalid or incomplete response, connection or TLS failure"
            )
            results[code] = {"state": "inconclusive", "reason": reason}
    ok = all(r["state"] != "inconclusive" for r in results.values())
    report = {
        "engagement": cfg["engagement"],
        "plan_sha256": token,
        "from": start.isoformat(),
        "until": end.isoformat(),
        "checked_at": latest.isoformat(),
        "complete": ok,
        "results": results,
    }
    if probe:
        write(site / "preflight.json", report)
    else:
        history = site / "reports"
        history.mkdir(mode=0o700, exist_ok=True)
        private(history, True)
        write(
            history / (latest.strftime("%Y%m%dT%H%M%SZ") + "-" + token[:12] + ".json"),
            report,
        )
        write(site / "latest.json", report)
    for code, item in results.items():
        print(code, item["state"], item.get("reason", len(item.get("findings", []))))
    require(ok, "Inconclusive checks. See the private report")


def main():
    os.umask(0o077)
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("command", choices=["verify", "plan", "preflight", "run"])
    p.add_argument("--site", type=Path)
    p.add_argument("--approve")
    args = p.parse_args()
    if args.command == "verify":
        print("Bundle SHA256", verify())
        return
    require(args.site is not None and not args.site.is_symlink(), "Specify --site")
    site = args.site.resolve(strict=True)
    data, token = plan(site)
    if args.command == "plan":
        write(site / "plan.json", data)
        print("Review plan.json. Plan SHA256", token)
        return
    require(
        args.approve == token,
        "Approval missing or plan changed. Review plan.json again",
    )
    with (site / "operation.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        run(site, data, token, args.command == "preflight")


if __name__ == "__main__":
    try:
        main()
    except PilotError as e:
        sys.exit("HOLD " + str(e))
    except (ValueError, TypeError, KeyError, OSError, AttributeError, IndexError) as e:
        sys.exit("HOLD Invalid site, credential, lock or file (" + type(e).__name__ + ")")
