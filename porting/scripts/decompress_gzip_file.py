#!/usr/bin/env python3
"""Decompress one gzip file without executing its contents."""

import gzip
import sys
from pathlib import Path

if len(sys.argv) != 3:
    raise SystemExit("usage: decompress_gzip_file.py input.gz output")
source, output = Path(sys.argv[1]), Path(sys.argv[2])
data = gzip.decompress(source.read_bytes())
if output.exists():
    raise SystemExit(f"refusing to overwrite {output}")
output.write_bytes(data)
print(f"wrote {output}: {len(data)} bytes")
