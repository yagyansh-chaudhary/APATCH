#!/usr/bin/env python3
"""Compare bzImage setup-header fields and compressed-payload boundaries."""

import struct
import sys
from pathlib import Path

if len(sys.argv) != 3:
    raise SystemExit("usage: compare_bzimage_headers.py original patched")
a = Path(sys.argv[1]).read_bytes()
b = Path(sys.argv[2]).read_bytes()
fields = {
    "setup_sects": (0x1F1, 1),
    "syssize": (0x1F4, 4),
    "boot_flag": (0x1FE, 2),
    "payload_offset": (0x248, 4),
    "payload_length": (0x24C, 4),
    "init_size": (0x260, 4),
    "kernel_alignment": (0x230, 4),
    "xloadflags": (0x236, 2),
    "handover_offset": (0x264, 4),
}
for name, (offset, size) in fields.items():
    av = int.from_bytes(a[offset:offset + size], "little")
    bv = int.from_bytes(b[offset:offset + size], "little")
    print(f"{name}: {av:#x} -> {bv:#x}{'  CHANGED' if av != bv else ''}")
print("setup-header differences:")
for offset in range(0x1F0, 0x280):
    if a[offset] != b[offset]:
        print(f"  {offset:#x}: {a[offset]:02x} -> {b[offset]:02x}")
