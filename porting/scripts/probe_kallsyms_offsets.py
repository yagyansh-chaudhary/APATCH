#!/usr/bin/env python3
"""Probe candidate kallsyms_offsets entries for known symbol indices."""

import struct
import sys
from pathlib import Path

if len(sys.argv) < 6:
    raise SystemExit("usage: probe_kallsyms_offsets.py flat table_start banner_idx banner_flat start_idx [start_flat]")
data = Path(sys.argv[1]).read_bytes()
table = int(sys.argv[2], 0)
banner_idx = int(sys.argv[3], 0)
banner_flat = int(sys.argv[4], 0)
start_idx = int(sys.argv[5], 0)
start_flat = int(sys.argv[6], 0) if len(sys.argv) > 6 else None
for label, index, expected in (("banner", banner_idx, banner_flat), ("start_kernel", start_idx, start_flat)):
    raw = struct.unpack_from("<i", data, table + index * 4)[0]
    print(f"{label}: index={index} raw={raw:#x} unsigned={raw & 0xffffffff:#x} expected={expected!r}")
    if expected is not None:
        print(f"  raw-match={raw == expected} percpu-match={-1 - raw == expected} indexed={raw + table + index * 4:#x}")
