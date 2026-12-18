#!/usr/bin/env python3
# Identify which backend produced rtB-fit's stream by comparing to candidates:
# zlib -9 gzip (in-process, OS=0xff), libdeflate-gzip -12, zopfli, gzip -9 -n.
import zlib, struct, subprocess, tempfile, os, sys

rtb = "/mnt/c/Users/user/Desktop/apatch/APATCH PORT/porting/build/boottest/rtB-fit.bzImage"
d = open(rtb, "rb").read()
ps = 0x42c4
pl = struct.unpack("<I", d[0x24c:0x250])[0]
do = zlib.decompressobj(47)
elf = do.decompress(d[ps:])
stream_len = len(d) - ps - len(do.unused_data)
rtb_stream = d[ps:ps + stream_len]
print("rtB stream", hex(stream_len), "hdr", rtb_stream[:10].hex())

co = zlib.compressobj(9, zlib.DEFLATED, 15 + 16, 8, zlib.Z_DEFAULT_STRATEGY)
z = co.compress(elf) + co.flush()
print("zlib -9 gzip match:", z == rtb_stream, "len", hex(len(z)))

tmp = tempfile.mkdtemp(prefix="bk")
elfp = os.path.join(tmp, "v")
open(elfp, "wb").write(elf)
for cmd in (["gzip", "-9", "-n", "-c"], ["libdeflate-gzip", "-12", "-c"], ["zopfli", "--gzip", "-c", "-i", "15"]):
    try:
        r = subprocess.run(cmd + [elfp], capture_output=True, timeout=300)
        print(cmd[0], "len", hex(len(r.stdout)), "match:", r.stdout == rtb_stream, "hdr", r.stdout[:10].hex())
    except FileNotFoundError:
        print(cmd[0], "not installed")
