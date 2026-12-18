#!/usr/bin/env python3
"""Locate kallsyms_offsets using banner and start_kernel anchors."""

import struct
import sys
from pathlib import Path

if len(sys.argv) not in (8, 10):
    raise SystemExit("usage: find_kallsyms_offsets_anchors.py flat approx banner_idx banner_flat start_idx fentry_idx count [range_start range_end]")

data = Path(sys.argv[1]).read_bytes()
approx, banner_idx, banner_flat, start_idx, fentry_idx, count = (int(value, 0) for value in sys.argv[2:8])
begin = int(sys.argv[8], 0) if len(sys.argv) == 10 else max(0x1000, approx - 0x1000)
end = int(sys.argv[9], 0) if len(sys.argv) == 10 else approx + 0x1000
nop5 = b"\x0f\x1f\x44\x00\x00"
endbr = b"\xf3\x0f\x1e\xfa"


def hookable(offset, fentry):
    if offset is None or offset < 0 or offset + 16 > len(data):
        return False
    code = data[offset:offset + 16]
    if code.startswith(nop5) or (code.startswith(endbr) and code[4:9] == nop5):
        return True
    site = 0 if code[0] == 0xe8 else (4 if code.startswith(endbr) and code[4] == 0xe8 else -1)
    if site < 0:
        return False
    rel = struct.unpack_from("<i", code, site + 1)[0]
    return offset + site + 5 + rel == fentry


found = 0
for table in range(begin, min(end, len(data) - count * 4), 4):
    banner_raw = struct.unpack_from("<i", data, table + banner_idx * 4)[0]
    start_raw = struct.unpack_from("<i", data, table + start_idx * 4)[0]
    fentry_raw = struct.unpack_from("<i", data, table + fentry_idx * 4)[0]
    candidates = []
    if banner_raw == banner_flat or -1 - banner_raw == banner_flat:
        candidates.append(("direct", 0, start_raw, fentry_raw))
    self_start = start_raw + table + start_idx * 4
    if banner_raw + table + banner_idx * 4 == banner_flat:
        candidates.append(("indexed", table, self_start, fentry_raw + table + fentry_idx * 4))
    bias = banner_flat - banner_raw
    candidates.append(("bias", bias, start_raw + bias, fentry_raw + bias))
    for mode, bias, start, fentry in candidates:
        if not hookable(start, fentry):
            continue
        previous = -(1 << 63)
        in_range = 0
        backward = 0
        for index in range(count):
            raw = struct.unpack_from("<i", data, table + index * 4)[0]
            if raw < previous:
                backward += 1
            previous = raw
            if mode == "indexed":
                flat = raw + table + index * 4
            elif mode == "direct":
                flat = -1 - raw if raw < 0 else raw
            else:
                flat = raw + bias
            if 0 <= flat <= len(data):
                in_range += 1
        accepted = in_range * 100 >= count * 97 and backward * 100 <= count
        if accepted:
            print(f"{mode}: table={table:#x} bias={bias:#x} start_kernel={start:#x} fentry={fentry:#x} in_range={in_range}/{count} backward={backward} code={data[start:start+16].hex()}")
        if accepted:
            found += 1
        if found >= 20:
            raise SystemExit(0)
print(f"candidates={found}")
