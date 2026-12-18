#!/usr/bin/env python3
"""Find direct base-relative kallsyms candidates from one known data symbol."""

import struct
import sys
from pathlib import Path

if len(sys.argv) != 7:
    raise SystemExit("usage: find_direct... flat banner_idx banner_flat start_idx fentry_idx count")
data = Path(sys.argv[1]).read_bytes()
banner_idx, banner_flat, start_idx, fentry_idx, count = (int(v, 0) for v in sys.argv[2:])
needle = struct.pack("<I", banner_flat)
position = 0
found = 0
while True:
    position = data.find(needle, position)
    if position < 0:
        break
    table = position - banner_idx * 4
    if table >= 0 and table + count * 4 <= len(data):
        start = struct.unpack_from("<i", data, table + start_idx * 4)[0]
        fentry = struct.unpack_from("<i", data, table + fentry_idx * 4)[0]
        if 0 <= start < len(data):
            print(f"table={table:#x} start={start:#x} fentry={fentry:#x} code={data[start:start+16].hex()}")
            found += 1
    position += 1
print(f"candidates={found}")
