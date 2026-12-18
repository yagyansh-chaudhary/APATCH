#!/usr/bin/env python3
"""Find hardcoded bzImage layout constants in setup/compat code."""

import struct
import sys
from pathlib import Path

if len(sys.argv) < 3:
    raise SystemExit("usage: find_boot_immediates.py image value...")
data = Path(sys.argv[1]).read_bytes()
limit = min(len(data), 0x6000)
values = [int(value, 0) for value in sys.argv[2:]]
for value in values:
    needle = struct.pack("<I", value)
    positions = []
    position = 0
    while True:
        position = data.find(needle, position, limit)
        if position < 0:
            break
        positions.append(position)
        position += 1
    print(f"{value:#x}: " + ", ".join(f"{p:#x}" for p in positions))
