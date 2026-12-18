#!/usr/bin/env python3
"""Byte-diff the two payload ELFs (stock vs rtB-fit) and report differing ranges."""
import gzip, struct

def payload_elf(path):
    b = open(path, "rb").read()
    off = 0x42c4
    ln = struct.unpack("<I", b[0x24c:0x250])[0]
    return gzip.decompress(b[off:off+ln])

a = payload_elf("/root/qemu2work/wsl2-kernel.bzImage")
b = payload_elf("/root/qemu2work/rtB-fit.bzImage")
print("sizes:", hex(len(a)), hex(len(b)))
n = min(len(a), len(b))
diffs = [i for i in range(n) if a[i] != b[i]]
print("total differing bytes:", len(diffs))
# group into ranges
ranges = []
if diffs:
    s = diffs[0]
    p = diffs[0]
    for i in diffs[1:]:
        if i - p > 64:
            ranges.append((s, p))
            s = i
        p = i
    ranges.append((s, p))
print("diff ranges (first 20):")
for s, e in ranges[:20]:
    print("  ", hex(s), "-", hex(e), "len", hex(e - s + 1))
print("num ranges:", len(ranges))
# where is ph0 text end? stock filesz 0x1e910cc -> file end 0x200000+0x1e910cc = 0x20e910cc
print("stock ph0 file end:", hex(0x200000 + 0x1e910cc))
print("rtB ph0 file end:", hex(0x200000 + 0x1ecb888))
