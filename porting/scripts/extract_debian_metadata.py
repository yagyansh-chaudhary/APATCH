#!/usr/bin/env python3
"""Extract boot/System.map-* and boot/config-* from a Debian kernel package."""

import io
import sys
import tarfile
from pathlib import Path

if len(sys.argv) != 3:
    raise SystemExit("usage: extract_debian_metadata.py kernel.deb empty-output-dir")

deb = Path(sys.argv[1]).read_bytes()
out_dir = Path(sys.argv[2])
if out_dir.exists() and any(out_dir.iterdir()):
    raise SystemExit("output directory must be empty")
out_dir.mkdir(parents=True, exist_ok=True)
if not deb.startswith(b"!<arch>\n"):
    raise SystemExit("not a Debian ar archive")

position = 8
payload = None
while position + 60 <= len(deb):
    header = deb[position:position + 60]
    position += 60
    size = int(header[48:58].decode("ascii").strip())
    name = header[:16].decode("ascii").strip().rstrip("/")
    if name.startswith("data.tar"):
        payload = deb[position:position + size]
        break
    position += size + (size & 1)
if payload is None:
    raise SystemExit("data.tar not found")

with tarfile.open(fileobj=io.BytesIO(payload), mode="r:*") as archive:
    for member in archive.getmembers():
        normalized = member.name.lstrip("./")
        if member.isfile() and (normalized.startswith("boot/System.map-") or normalized.startswith("boot/config-")):
            data = archive.extractfile(member).read()
            destination = out_dir / Path(normalized).name
            destination.write_bytes(data)
            print(f"{destination}: {len(data)} bytes")
