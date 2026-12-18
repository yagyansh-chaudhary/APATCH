#!/usr/bin/env python3 -I
import struct, sys, zlib, subprocess, os, tempfile
B = "/mnt/c/Users/user/Desktop/apatch/APATCH PORT/porting/build/boottest"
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
sbz, sstart, slen, self_ = elf_of(os.path.join(B, "wsl2-kernel.bzImage"))
rbz, rstart, rlen, relf = elf_of(os.path.join(B, "rtB.bzImage"))
d = tempfile.mkdtemp(prefix="cprobe2-")
def run(cmd, data, tag):
    inp = os.path.join(d, "in-"+tag); outp = os.path.join(d, "out-"+tag)
    open(inp, "wb").write(data)
    r = subprocess.run(cmd + [inp], stdout=open(outp,"wb"), stderr=subprocess.DEVNULL)
    return os.path.getsize(outp) if r.returncode == 0 else None
probes = [
  ("libdeflate-gzip -12", ["libdeflate-gzip", "-12", "-c"]),
  ("libdeflate-gzip -12 --long", ["libdeflate-gzip", "-12", "--long", "-c"]),
  ("zopfli --gzip -i5", ["zopfli", "--gzip", "-c", "-i5"]),
  ("zopfli --gzip -i50", ["zopfli", "--gzip", "-c", "-i50"]),
  ("zopfli --gzip -i200", ["zopfli", "--gzip", "-c", "-i200"]),
]
for name, cmd in probes:
    for tag, data in (("stock", self_), ("rtB", relf)):
        sz = run(cmd, data, tag)
        print("%-24s %-5s -> %s" % (name, tag, ("%#x (%d)" % (sz, sz)) if sz else "FAILED"))
print("slot=%#x  rtB needs <= slot to stay in place; file slack=%#x" % (slen, len(sbz)-(sstart+slen)))
