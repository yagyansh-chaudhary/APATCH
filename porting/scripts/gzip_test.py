#!/usr/bin/env python3
# Round-trip test: does GNU gzip -9 -n reproduce the stock stream byte-for-byte
# from the stock decompressed ELF? And what does the stock stream look like
# (block structure) vs zlib -9?
import struct, zlib, sys, subprocess, os, tempfile

stock = sys.argv[1]
d = open(stock, "rb").read()
ps = 0x42c4
do = zlib.decompressobj(47)
elf = do.decompress(d[ps:])
stock_stream = d[ps:ps + 0xe978ae]

tmp = tempfile.mkdtemp(prefix="gztest")
elfp = os.path.join(tmp, "vmlinux")
open(elfp, "wb").write(elf)
outp = os.path.join(tmp, "out.gz")
r = subprocess.run(["gzip", "-9", "-n", "-c", elfp], capture_output=True)
gz = r.stdout
print("gzip -9 -n len:", hex(len(gz)), "identical to stock stream?", gz == stock_stream)
if gz != stock_stream:
    n = min(len(gz), len(stock_stream))
    diff = next((i for i in range(n) if gz[i] != stock_stream[i]), None)
    print("first diff at", hex(diff) if diff is not None else "len only", "hdr gz:", gz[:10].hex(), "hdr stock:", stock_stream[:10].hex())

# zlib -9 gzip for comparison
co = zlib.compressobj(9, zlib.DEFLATED, 15 + 16, 8, zlib.Z_DEFAULT_STRATEGY)
z = co.compress(elf) + co.flush()
print("zlib -9 gzip len:", hex(len(z)), "hdr:", z[:10].hex())
print("zlib len - stock len =", hex(len(z) - len(stock_stream)))

# try gzip -6 (default)
for lvl in ["-1", "-6", "-9"]:
    r = subprocess.run(["gzip", lvl, "-n", "-c", elfp], capture_output=True)
    print(f"gzip {lvl} -n len:", hex(len(r.stdout)), "match stock:", r.stdout == stock_stream)

# memLevel variations of zlib with gzip wrapper
for ml in [8, 9]:
    for strat in [zlib.Z_DEFAULT_STRATEGY, zlib.Z_FILTERED]:
        co = zlib.compressobj(9, zlib.DEFLATED, 15 + 16, ml, strat)
        z = co.compress(elf) + co.flush()
        print(f"zlib -9 memLevel={ml} strat={strat} len={len(z):#x} match={z == stock_stream}")

# compare deflate block headers: parse first block header bits of stock vs zlib
def first_block_info(b):
    # b[10] is first deflate byte (after 10-byte gzip hdr)
    byte = b[10]
    bfinal = byte & 1
    btype = (byte >> 1) & 3
    return bfinal, btype
print("stock first block (bfinal,btype):", first_block_info(stock_stream))
print("zlib   first block (bfinal,btype):", first_block_info(z))
