#!/usr/bin/env python3
# Build the full qemu test matrix in one go, saving space: reuse ONE work dir,
# delete each image after booting. Variants:
#  elf: stock / rtB
#  compressor: gz9 (gzip -9 -n), zlib9, ld9, ld10, ld12, zop
#  For each: stream, if stream <= stock_slot: pad to slot, tail verbatim,
#  plen=stream_len, init=stock. Else: skip (or grow: plen=stream, tail appended
#  after stream — geometry broken, but still test to see console).
import struct, zlib, subprocess, os, sys, tempfile, shutil

BT = "/mnt/c/Users/user/Desktop/apatch/APATCH PORT/porting/build/boottest"
stock_p = f"{BT}/wsl2-kernel.bzImage"
rtb_p = f"{BT}/rtB-fit.bzImage"
W = "/root/qmx"
shutil.rmtree(W, ignore_errors=True)
os.makedirs(W)

s = bytearray(open(stock_p, "rb").read())
rtb = open(rtb_p, "rb").read()
ps = 0x42c4
pl = struct.unpack("<I", s[0x24c:0x250])[0]
tail = bytes(s[ps + pl:])

do = zlib.decompressobj(47)
stock_elf = do.decompress(bytes(s[ps:]))
do2 = zlib.decompressobj(47)
rtb_elf = do2.decompress(rtb[ps:])

tmp = tempfile.mkdtemp()
elfs = {}
for tag, e in (("s", stock_elf), ("p", rtb_elf)):
    p = os.path.join(tmp, tag)
    open(p, "wb").write(e)
    elfs[tag] = p

def get_stream(cmd, src):
    return subprocess.run(cmd + [src], capture_output=True, timeout=900).stdout

comps = {
    "gz9": ["gzip", "-9", "-n", "-c"],
    "zlib9": None,
    "ld9": ["libdeflate-gzip", "-9", "-c"],
    "ld10": ["libdeflate-gzip", "-10", "-c"],
    "ld12": ["libdeflate-gzip", "-12", "-c"],
    "zop": ["zopfli", "--gzip", "-c", "--i", "1000"],
}

def zlib9_stream(src):
    data = open(src, "rb").read()
    co = zlib.compressobj(9, zlib.DEFLATED, 15 + 16, 8, zlib.Z_DEFAULT_STRATEGY)
    return co.compress(data) + co.flush()

results = []
for tag in ("s", "p"):
    src = elfs[tag]
    for cname, cmd in comps.items():
        st = zlib9_stream(src) if cmd is None else get_stream(cmd, src)
        fits = len(st) <= pl
        v = bytearray(s[:ps]) + st
        if fits:
            v += b"\0" * (pl - len(st)) + tail
        else:
            v += tail  # geometry broken (tail appended right after stream)
        struct.pack_into("<I", v, 0x24c, len(st))
        struct.pack_into("<I", v, 0x260, 0x2a4a000)
        name = f"{tag}_{cname}"
        path = os.path.join(W, name + ".bzImage")
        open(path, "wb").write(bytes(v))
        results.append((name, len(st), fits, path))
        print(name, "stream", hex(len(st)), "fits_slot", fits)

# save results list for the runner
import json
json.dump([(n, sl, f, p) for n, sl, f, p in results], open(f"{W}/matrix.json", "w"))
print("matrix built")
