#!/usr/bin/env python3 -I
# Probe: how small can the PATCHED elf (rtB payload) compress with each codec?
# And how big is the stock elf compressed with each codec (roundtrip)?
import struct, sys, zlib, subprocess, os, tempfile

B = "/mnt/c/Users/user/Desktop/apatch/APATCH PORT/porting/build/boottest"
stock = os.path.join(B, "wsl2-kernel.bzImage")
rtB   = os.path.join(B, "rtB.bzImage")

def elf_of(path):
    bz = open(path, "rb").read()
    setup = bz[0x1f1] or 4
    ps = (setup + 1) * 512
    poff = struct.unpack_from("<H", bz, 0x248)[0]
    plen = struct.unpack_from("<I", bz, 0x24c)[0]
    start = ps + poff
    d = zlib.decompressobj(16 + zlib.MAX_WBITS)
    elf = d.decompress(bz[start:start+plen]) + d.flush()
    return bz, start, plen, elf

sbz, sstart, slen, self_ = elf_of(stock)
rbz, rstart, rlen, relf = elf_of(rtB)
print("stock elf %#x  slot %#x (0x%x)" % (len(self_), slen, slen))
print("rtB   elf %#x  slot %#x" % (len(relf), rlen))
print("rtB - stock elf = %#x" % (len(relf) - len(self_)))

d = tempfile.mkdtemp(prefix="cprobe-")
def run(cmd, data):
    inp = os.path.join(d, "in")
    outp = os.path.join(d, "out")
    open(inp, "wb").write(data)
    r = subprocess.run(cmd + [inp], stdout=open(outp, "wb"), stderr=subprocess.DEVNULL)
    if r.returncode != 0: return None
    return os.path.getsize(outp)

tools = {
    "gzip -9":   ["gzip", "-9", "-n", "-c"],
    "gzip -9 --rsyncable": ["gzip", "-9", "-n", "--rsyncable", "-c"],
    "xz -9 (not gzip)": ["xz", "-9", "-c", "-T0"],
    "xz -9e (not gzip)": ["xz", "-9e", "-c", "-T0"],
}
for name, cmd in tools.items():
    for tag, data in (("stock", self_), ("rtB", relf)):
        sz = run(cmd, data)
        print("%-24s %-5s -> %s (0x%x)" % (name, tag, sz, sz) if sz else "%-24s %-5s -> FAILED" % (name, tag))

# python zlib levels for rtB
for lvl in (9,):
    co = zlib.compressobj(lvl, zlib.DEFLATED, 15+16, 9, zlib.Z_FILTERED)
    c = co.compress(relf) + co.flush()
    print("zlib level %d memLevel 9 FILTERED rtB -> %#x" % (lvl, len(c)))
co = zlib.compressobj(9, zlib.DEFLATED, 15+16, 8, zlib.Z_DEFAULT_STRATEGY)
c = co.compress(relf) + co.flush()
print("zlib level 9 default rtB -> %#x" % len(c))
co = zlib.compressobj(9, zlib.DEFLATED, 15+16, 9, zlib.Z_DEFAULT_STRATEGY)
c = co.compress(relf) + co.flush()
print("zlib level 9 memLevel 9 default rtB -> %#x" % len(c))
print("SLOT stock payload_length = %#x; rtB grew by %#x" % (slen, rlen - slen))
print("file slack stock = %#x" % (len(sbz) - (sstart + slen)))
