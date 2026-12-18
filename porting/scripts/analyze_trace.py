#!/usr/bin/env python3
import sys, re
addrs = []
for line in open(sys.argv[1]):
    m = re.match(r"^0x([0-9a-f]+):", line)
    if m:
        addrs.append(int(m.group(1), 16))
hi = [a for a in addrs if 0x03000000 <= a < 0x04000000]
print("blocks in 0x03000000-0x04000000:", len(hi), ("min " + hex(min(hi)) + " max " + hex(max(hi))) if hi else "")
k = [a for a in addrs if a >= 0x01000000]
print("blocks >= 0x01000000:", len(k), ("min " + hex(min(k)) + " max " + hex(max(k))) if k else "")
# first block >= 0x1000000 in sequence order
for i, a in enumerate(addrs):
    if a >= 0x01000000:
        print("first kernel-area block at trace index", i, hex(a))
        break
# last 20 unique addrs
print("last 20 addrs:", [hex(a) for a in addrs[-20:]])
