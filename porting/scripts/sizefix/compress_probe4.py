#!/usr/bin/env python3 -I
import struct, zlib, subprocess, os, tempfile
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
d = tempfile.mkdtemp(prefix="cprobe4-")
inp = os.path.join(d, "in"); outp = os.path.join(d, "out")
open(inp, "wb").write(relf)
r = subprocess.run(["zopfli", "--gzip", "-c", "-i15", "--deflate=huffman_only", inp], stdout=open(outp,"wb"), stderr=subprocess.DEVNULL)
print("zopfli huffman_only -i15 rtB ->", os.path.getsize(outp) if r.returncode==0 else "FAILED", flush=True)
