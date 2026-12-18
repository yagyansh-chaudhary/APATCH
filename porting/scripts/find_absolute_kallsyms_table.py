#!/usr/bin/env python3
"""Check for an absolute 64-bit kallsyms_addresses table."""

import struct
import sys
from pathlib import Path

if len(sys.argv) != 7:
    raise SystemExit("usage: find_absolute... flat banner_idx banner_flat start_idx fentry_idx count")
data = Path(sys.argv[1]).read_bytes()
banner_idx, banner_flat, start_idx, fentry_idx, count = (int(v, 0) for v in sys.argv[2:])
base = 0xFFFFFFFF81000000
needle = struct.pack("<Q", base + banner_flat)
position = 0
found = 0
while True:
    position = data.find(needle, position)
    if position < 0:
        break
    table = position - banner_idx * 8
    if table >= 0 and table + count * 8 <= len(data):
        start = struct.unpack_from("<Q", data, table + start_idx * 8)[0] - base
        fentry = struct.unpack_from("<Q", data, table + fentry_idx * 8)[0] - base
        if 0 <= start < len(data):
            print(f"table={table:#x} start={start:#x} fentry={fentry:#x} code={data[start:start+16].hex()}")
            found += 1
    position += 1
print(f"candidates={found}")
