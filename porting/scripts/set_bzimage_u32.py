#!/usr/bin/env python3
"""Set one little-endian u32 in a bzImage for a boot diagnostic."""

import struct
import sys
from pathlib import Path

if len(sys.argv) != 5:
    raise SystemExit("usage: set_bzimage_u32.py input output offset value")
source, output = Path(sys.argv[1]), Path(sys.argv[2])
offset, value = int(sys.argv[3], 0), int(sys.argv[4], 0)
data = bytearray(source.read_bytes())
if output.exists():
    raise SystemExit(f"refusing to overwrite {output}")
struct.pack_into("<I", data, offset, value)
output.write_bytes(data)
print(f"wrote {output}: [{offset:#x}]={value:#x}")
