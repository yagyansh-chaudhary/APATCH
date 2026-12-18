#!/usr/bin/env python3 -I
import struct, zlib, subprocess, os, tempfile, time
B = "/mnt/c/Users/user/Desktop/apatch/APATCH PORT/porting/build/boottest"
def elf_of(path):
    bz = open(path, "rb").read()
    setup = bz[0x1f1] or 4
    ps = (setup + 1) * 512
    start = ps + struct.unpack_from("<H", bz, 0x248)[0]
    plen = struct.unpack_from("<I", bz, 0x24c)[0]
    d = zlib.decompressobj(16 + zlib.MAX_WBITS)
    return d.decompress(bz[start:start+plen]) + d.flush()
relf = elf_of(os.path.join(B, "rtB.bzImage"))
self_ = elf_of(os.path.join(B, "wsl2-kernel.bzImage"))
d = tempfile.mkdtemp(prefix="cprobe5-")
def run(args, data, tag):
    inp = os.path.join(d, "in-"+tag); outp = os.path.join(d, "out-"+tag)
    open(inp, "wb").write(data)
    t0 = time.time()
    r = subprocess.run(["zopfli", "--gzip", "-c"] + args + [inp], stdout=open(outp,"wb"), stderr=subprocess.DEVNULL)
    sz = os.path.getsize(outp) if r.returncode==0 else None
    return sz, time.time()-t0
for args in (["--i5"], ["--i15"], ["--i30"]):
    for tag, data in (("rtB", relf), ("stock", self_)):
        sz, dt = run(args, data, tag+"-".join(args))
        print("zopfli %-6s %-5s -> %s  (%.0fs)" % (" ".join(args), tag, ("%#x (%d)" % (sz, sz)) if sz else "FAILED", dt), flush=True)
print("slot=%#x" % 0xe978ae, flush=True)
