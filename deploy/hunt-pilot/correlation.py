"""Offline correlation for complete, bounded Elastic EQL responses. Python 3.11+."""

import argparse
import json
from collections import defaultdict, deque
from datetime import UTC, datetime, timedelta
from ipaddress import ip_address
from pathlib import Path, PureWindowsPath


def field(row, key):
    src = row["_source"]
    if key in src:
        val = src[key]
    else:
        val = src
        for part in key.split("."):
            val = val[part]
    if not isinstance(val, str) or not val.strip() or val in {"-", "unknown"}:
        raise ValueError("Missing or ambiguous field " + key)
    return val


def at(row):
    dt = datetime.fromisoformat(field(row, "@timestamp"))
    if dt.tzinfo is None:
        raise ValueError("UTC offset required")
    return dt.astimezone(UTC)


def ref(row):
    return [row["_index"], row["_id"]]


def complete(result, kind):
    if any(
        result.get(k) for k in ("is_partial", "is_running", "timed_out", "shard_failures", "error")
    ):
        raise ValueError("Incomplete Elastic response")
    hits = result["hits"]
    rows = hits[kind]
    total = hits["total"]
    if total["relation"] != "eq" or total["value"] != len(rows) or len(rows) >= 1000:
        raise ValueError("Result cap or partial response. Narrow the scope with overlap.")
    return rows


def review(hunt, response):
    rows = complete(response, "sequences" if hunt == 2 else "events")
    if hunt == 1:
        return [
            {
                "host": field(r, "host.id"),
                "time": at(r).isoformat(),
                "target": field(r, "winlog.event_data.TargetObject"),
                "evidence": [ref(r)],
            }
            for r in rows
        ]
    groups = defaultdict(list)
    if hunt == 2:
        for seq in rows:
            login, service = seq["events"]
            key = (
                str(ip_address(field(login, "source.ip"))),
                field(login, "winlog.event_data.TargetUserSid"),
            )
            host = field(login, "host.id")
            if (
                host != field(service, "host.id")
                or at(service) - at(login) > timedelta(minutes=10)
                or at(service) <= at(login)
            ):
                raise ValueError("Unconfirmed sequence order or host")
            groups[key].append((at(service), host, [ref(login), ref(service)]))
    elif hunt == 3:
        for row in rows:
            key = tuple(field(row, k) for k in ("host.id", "user.id", "process.entity_id"))
            path = PureWindowsPath(field(row, "file.path"))
            if (
                not path.is_absolute()
                or path.drive.startswith(("\\\\?\\", "\\\\.\\"))
                or not path.drive.startswith("\\\\")
                or ".." in path.parts
                or not path.name
            ):
                raise ValueError("Expected a normalized UNC file path")
            groups[key].append((at(row), str(path).casefold(), [ref(row)]))
    else:
        raise ValueError("Expected 1, 2 or 3")
    results = []
    span = timedelta(minutes=30 if hunt == 2 else 1)
    for key, records in sorted(groups.items()):
        window = deque()
        for now, value, ids in sorted(records):
            window.append((now, value, ids))
            while now - window[0][0] > span:
                window.popleft()
            unique = {x[1] for x in window}
            if hunt == 2:
                if len(unique) < 2:
                    continue
                facts = {
                    "source": key[0],
                    "sid": key[1],
                    "destinations": sorted(unique),
                }
            else:
                if len(unique) < 20:
                    continue
                dirs = {PureWindowsPath(x).parent for x in unique}
                if len(dirs) < 3:
                    continue
                facts = {
                    "host": key[0],
                    "user": key[1],
                    "process": key[2],
                    "files": len(unique),
                    "directories": len(dirs),
                }
            results.append(
                dict(
                    **facts,
                    start=window[0][0].isoformat(),
                    end=now.isoformat(),
                    evidence=[i for x in window for i in x[2]],
                )
            )
            break
    return results


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("hunt", type=int, choices=[1, 2, 3])
    parser.add_argument("response", type=Path)
    args = parser.parse_args()
    try:
        matches = review(args.hunt, json.loads(args.response.read_text(encoding="utf8")))
        print(json.dumps({"review_groups": len(matches), "findings": matches}, indent=2))
    except (ValueError, KeyError, TypeError, IndexError, OSError) as error:
        parser.error(f"Inconclusive. Check exports and field mappings. {error}")
