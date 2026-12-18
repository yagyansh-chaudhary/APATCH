#!/usr/bin/env python3 -I
import struct
base = "/mnt/c/Users/user/Desktop/apatch/APATCH PORT/porting/build/boottest/"
data = open(base + "vmlinux-zstd.elf", "rb").read()
FLAT = 0x200000
def flat(foff): return foff - FLAT
def foff(f): return f + FLAT

names_flat = 0x01a0147c
mk_flat = 0x01dbede4
ti_flat = 0x01dc01c0
tt_flat = 0x01dbfe08
num = 264234
banner_idx = 177454
sk_idx = 240026

# banners flat offsets from kptools log
banners = [0x18000e0, 0x1a01380]

def u32(f): return struct.unpack_from("<i", data, foff(f))[0]
def u64(f): return struct.unpack_from("<Q", data, foff(f))[0]

# candidate layout A: [offsets num*4][relative_base u64][num_syms u32][names...]
# => relative_base at names-12, num_syms at names-4
print("num_syms @names-4:", hex(u32(names_flat-4) & 0xffffffff))
print("relative_base @names-12:", hex(u64(names_flat-12)))
print("u64 @names-8:", hex(u64(names_flat-8)))

# search backwards from names for the offsets table end: monotonic s32 run
# The offsets table ends at names-12 (relative_base) or names-4 (num_syms).
# Walk back from names-12 while values are "increasing forward" i.e. going backward non-increasing... 
# Simpler: for candidate start S in [names-12 - num*4 - 64, names-12 - num*4 + 64],
# check entry[banner_idx] == banner flat.
target_end = names_flat - 12
lo = target_end - num*4 - 0x400
hi = target_end - num*4 + 0x400
cands = []
for S in range(lo & ~3, hi, 4):
    e = u32(S + banner_idx*4) & 0xffffffff
    if e in banners:
        cands.append(S)
print("candidate offsets starts (banner match):", [hex(c) for c in cands])
for S in cands[:6]:
    vals = [u32(S + 4*k) & 0xffffffff for k in range(num)]
    mono = sum(1 for k in range(num-1) if vals[k] <= vals[k+1])
    sk = vals[sk_idx]
    print("S=%#x end=%#x mono=%.5f sk_flat=%#x bytes=%s" % (S, S+num*4, mono/(num-1), sk, data[foff(sk):foff(sk)+24].hex() if sk < 0x4000000 else "oor"))

# also print region around names-16..names
print("bytes names-32..names:", data[foff(names_flat-32):foff(names_flat)].hex())
# markers elem: check u64 read too
print("u64 @markers:", hex(u64(mk_flat)))
# token_index location relative: ti_flat - tt_flat = 0x3b8 = 952; idx[255]=948 + tok255 len+1... ok
# search for relative_base 0xffffffff81000000 in [names-0x1000, names]
pat = struct.pack("<Q", 0xffffffff81000000)
i = foff(names_flat - 0x1000)
hits = []
while True:
    j = data.find(pat, i, foff(names_flat))
    if j < 0: break
    hits.append(flat(j)); i = j+1
print("relative_base hits before names:", [hex(h) for h in hits])
# also scan whole region before markers
i = foff(mk_flat - 0x20000)
hits2 = []
while True:
    j = data.find(pat, i, foff(mk_flat))
    if j < 0: break
    hits2.append(flat(j)); i = j+1
print("relative_base hits in [markers-0x20000, markers):", [hex(h) for h in hits2][:20])
