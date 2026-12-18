#!/usr/bin/env python3
"""Set the bzImage payload_length field for a boot-compatibility diagnostic."""

import struct
import sys
from pathlib import Path

if len(sys.argv) != 4:
    raise SystemExit("usage: set_bzimage_payload_length.py input output length")
source, output = Path(sys.argv[1]), Path(sys.argv[2])
length = int(sys.argv[3], 0)
data = bytearray(source.read_bytes())
if output.exists():
    raise SystemExit(f"refusing to overwrite {output}")
struct.pack_into("<I", data, 0x24C, length)
output.write_bytes(data)
print(f"wrote {output}: payload_length={length:#x}")
