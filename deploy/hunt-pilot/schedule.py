"""Manage only this site's supervised, read-only user timer."""

import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))
from pilot import PilotError, load, plan, require, stamp, valid_now  # noqa: E402


def system(*args):
    subprocess.run(["systemctl", "--user", *args], check=True)


def metadata(site):
    slug = hashlib.sha256(os.fsencode(site)).hexdigest()[:16]
    unit = "hecate-pilot-" + slug
    base = Path(os.environ.get("XDG_CONFIG_HOME") or Path.home() / ".config") / "systemd/user"
    return unit, base


def install(site, approval):
    data, token = plan(site)
    require(approval == token, "Changed plan. Review and test again")
    valid_now(data["scope"])
    now = datetime.now(UTC)
    for item in ["preflight.json", "latest.json"]:
        receipt = load(site / item)
        require(
            receipt["complete"]
            and receipt["plan_sha256"] == token
            and timedelta(0) <= now - stamp(receipt["checked_at"]) < timedelta(hours=1),
            "Need successful preflight and supervised run within the last hour",
        )
    for path in [site, ROOT, sys.executable]:
        require(
            re.fullmatch(r"/[a-zA-Z0-9._/-]+", str(path)),
            "Use simple absolute paths for systemd",
        )
    unit, base = metadata(site)
    base.mkdir(parents=True, exist_ok=True)
    texts = {
        "service": f"""[Unit]
Description=Hecate scoped pilot {unit}
[Service]
Type=oneshot
ExecStart={sys.executable} -IB {ROOT}/pilot.py run --site {site} --approve {token}
NoNewPrivileges=yes
UMask=0077
TimeoutStartSec=240
LimitCORE=0
""",
        "timer": f"""[Unit]
Description=Hecate scoped pilot {unit}
[Timer]
OnActiveSec=10s
OnUnitInactiveSec=5min
AccuracySec=1s
Unit={unit}.service
[Install]
WantedBy=timers.target
""",
    }
    files = {ext: base / (unit + "." + ext) for ext in texts}
    require(
        not any(os.path.lexists(f) for f in files.values()),
        "Existing timer. Remove it explicitly before reinstalling",
    )
    written = []
    try:
        for ext, path in files.items():
            with path.open("x") as out:
                written.append(path)
                out.write(texts[ext])
        system("daemon-reload")
        system("enable", "--now", unit + ".timer")
        system("is-active", unit + ".timer")
    except BaseException:
        if len(written) == 2:
            system("disable", "--now", unit + ".timer")
            system("stop", unit + ".service")
        for f in written:
            f.unlink(missing_ok=True)
        system("daemon-reload")
        raise
    print("Installed", unit)


def remove(site):
    unit, base = metadata(site)
    files = [base / (unit + "." + ext) for ext in ["service", "timer"]]
    if not any(os.path.lexists(f) for f in files):
        print("No managed units")
        return
    for f in files:
        require(
            f.is_file()
            and not f.is_symlink()
            and f.stat().st_uid == os.getuid()
            and "Description=Hecate scoped pilot " + unit in f.read_text().splitlines(),
            "Unit ownership or contents changed. Inspect manually",
        )
    system("disable", "--now", unit + ".timer")
    system("stop", unit + ".service")
    for f in files:
        f.unlink()
    system("daemon-reload")
    print("Removed", unit, "and retained private records")


def main():
    os.umask(0o077)
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("command", choices=["install", "status", "remove"])
    p.add_argument("--site", required=True, type=Path)
    p.add_argument("--approve")
    a = p.parse_args()
    site = a.site.resolve()
    if a.command == "install":
        install(site, a.approve)
    elif a.command == "remove":
        remove(site)
    else:
        unit, _ = metadata(site)
        system(
            "show",
            unit + ".timer",
            "-p",
            "ActiveState",
            "-p",
            "LastTriggerUSec",
            "-p",
            "NextElapseUSecMonotonic",
        )
        system(
            "show",
            unit + ".service",
            "-p",
            "Result",
            "-p",
            "ExecMainStatus",
            "-p",
            "ExecMainExitTimestamp",
        )


if __name__ == "__main__":
    try:
        main()
    except PilotError as e:
        sys.exit("HOLD " + str(e))
    except (
        OSError,
        KeyError,
        subprocess.SubprocessError,
        ValueError,
        json.JSONDecodeError,
    ):
        sys.exit("HOLD Verify the user service manager, configuration and receipts")
