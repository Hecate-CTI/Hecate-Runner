"""Run the standalone pilot suite from an extracted distribution on each CI interpreter."""

import hashlib
import json
import subprocess
import sys
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
NAME = "Hecate-Elastic-Pilot"


def test_elastic_pilot_release(tmp_path: Path) -> None:
    python = [sys.executable, "-IB"]
    build = [*python, str(ROOT / "scripts/build-elastic-pilot.py")]
    for folder in ("first", "second"):
        subprocess.run([*build, folder], cwd=tmp_path, check=True)
    archive = tmp_path / "first" / f"{NAME}-1.0.zip"
    assert archive.read_bytes() == (tmp_path / "second" / archive.name).read_bytes()
    checksum = hashlib.sha256(archive.read_bytes()).hexdigest()
    assert archive.with_suffix(".zip.sha256").read_text() == f"{checksum}  {archive.name}\n"
    with zipfile.ZipFile(archive) as bundle:
        assert bundle.testzip() is None
        bundle.extractall(tmp_path)
    kit = tmp_path / NAME
    assert (kit / "LICENSE").read_bytes() == (ROOT / "LICENSE").read_bytes()
    assert (kit / "Start.md").is_file()
    assert (kit / "Pilot.xlsx").is_file()
    catalog = json.loads((kit / "catalog.json").read_bytes())
    assert len(catalog) == 19
    for code in catalog:
        assert (kit / "hunts" / code / "Hunt.md").is_file()
    assert (kit / "tests/test_delivery.py").is_file()
    assert (kit / "tests/test_task_fields.py").is_file()
    subprocess.run([*python, "pilot.py", "verify"], cwd=kit, check=True)
    subprocess.run([*python, "-m", "unittest", "discover", "-s", "tests"], cwd=kit, check=True)
