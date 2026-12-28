"""Build the standalone pilot from its manifest and the two distribution documents."""

import argparse
import hashlib
import json
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
KIT = ROOT / "deploy/hunt-pilot"
NAME = "Hecate-Elastic-Pilot"


def build(output: Path) -> Path:
    manifest = (KIT / "manifest.json").read_bytes()
    files = {
        "manifest.json": manifest,
        "LICENSE": (ROOT / "LICENSE").read_bytes(),
        "Start.md": (ROOT / "docs/ELASTIC-PILOT.md").read_bytes(),
    }
    for name, expected in json.loads(manifest).items():
        path = KIT / name
        if (
            name in files
            or "\\" in name
            or path.resolve() != path
            or not path.is_relative_to(KIT)
            or path.relative_to(KIT).as_posix() != name
        ):
            raise ValueError(f"Invalid member {name!r}")
        content = path.read_bytes()
        if "sha256:" + hashlib.sha256(content).hexdigest() != expected:
            raise ValueError(f"Unexpected content for {name}")
        files[name] = content

    output.mkdir(parents=True, exist_ok=True)
    archive = output / f"{NAME}-1.0.zip"
    # Fixed timestamps, permissions and no compression keep builds byte-identical.
    with zipfile.ZipFile(archive, "x") as bundle:
        for name, content in sorted(files.items()):
            entry = zipfile.ZipInfo(f"{NAME}/{name}")
            entry.create_system = 3
            entry.external_attr = 0o100644 << 16
            bundle.writestr(entry, content)
    checksum = hashlib.sha256(archive.read_bytes()).hexdigest()
    with archive.with_suffix(".zip.sha256").open("x", encoding="ascii") as stream:
        stream.write(f"{checksum}  {archive.name}\n")
    return archive


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path, help="Fresh directory for the ZIP and SHA-256")
    print(build(parser.parse_args().output))
