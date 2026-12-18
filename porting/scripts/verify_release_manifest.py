#!/usr/bin/env python3
"""Verify every file and SHA-256 hash in an APatch release MANIFEST.txt."""

import hashlib
import sys
from pathlib import Path

if len(sys.argv) != 2:
    raise SystemExit("usage: verify_release_manifest.py dist-directory")
root = Path(sys.argv[1])
manifest = root / "MANIFEST.txt"
checked = 0
for line in manifest.read_text(encoding="utf-8").splitlines():
    fields = line.split()
    if len(fields) != 3 or len(fields[2]) != 64:
        continue
    name, size_text, expected = fields
    path = root / name
    if not path.is_file():
        raise SystemExit(f"MISSING: {name}")
    data = path.read_bytes()
    if int(size_text) != len(data):
        raise SystemExit(f"SIZE MISMATCH: {name}")
    actual = hashlib.sha256(data).hexdigest()
    if actual != expected:
        raise SystemExit(f"HASH MISMATCH: {name}: {actual} != {expected}")
    print(f"OK: {name}")
    checked += 1
if not checked:
    raise SystemExit("no artifacts found in manifest")
print(f"verified {checked} artifacts")
