#!/usr/bin/env python3
"""Copy a byte range from a file without executing its contents."""

import sys
from pathlib import Path

if len(sys.argv) != 5:
    raise SystemExit("usage: slice_file.py input output offset size")
source, output = Path(sys.argv[1]), Path(sys.argv[2])
offset, size = int(sys.argv[3], 0), int(sys.argv[4], 0)
data = source.read_bytes()
if offset < 0 or size < 0 or offset + size > len(data):
    raise SystemExit("requested range is outside the input")
if output.exists():
    raise SystemExit(f"refusing to overwrite {output}")
output.write_bytes(data[offset:offset + size])
print(f"wrote {output}: {size} bytes")
