#!/usr/bin/env python3 -I
import struct, sys, zlib
def load(path):
    bz = open(path, "rb").read()
    setup = bz[0x1f1] or 4
    ps = (setup + 1) * 512
    start = ps + struct.unpack_from("<H", bz, 0x248)[0]
    plen = struct.unpack_from("<I", bz, 0x24c)[0]
    d = zlib.decompressobj(16 + zlib.MAX_WBITS)
    elf = d.decompress(bz[start:start+plen]) + d.flush()
    return bz, start, plen, elf, len(d.unused_data)
sbz, ss, sl, se, su = load(sys.argv[1])
cbz, cs, cl, ce, cu = load(sys.argv[2])
send, cend = ss+sl, cs+cl
# header region outside payload: [0, payload_start) and [payload_end, EOF)
diffs_out = []
for o in range(0, min(ss, cs)):
    if sbz[o] != cbz[o]: diffs_out.append(o)
for o in range(max(send, cend), min(len(sbz), len(cbz))):
    if sbz[o] != cbz[o]: diffs_out.append(o)
print("byte diffs OUTSIDE the gzip payload region:", len(diffs_out), [hex(x) for x in diffs_out[:20]])
# how many bytes differ INSIDE the payload region
in_diff = sum(1 for o in range(ss, min(send, cend)) if sbz[o] != cbz[o])
print("payload region size %#x, bytes differing: %d" % (min(send,cend)-ss, in_diff))
print("gzip stream prefix common length:")
n = 0
while n < min(send,cend)-ss and sbz[ss+n] == cbz[ss+n]: n += 1
print("  common prefix %#x" % n)
