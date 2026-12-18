#!/usr/bin/env python3 -I
import struct
base = "/mnt/c/Users/user/Desktop/apatch/APATCH PORT/porting/build/boottest/"
data = open(base + "vmlinux-zstd.elf", "rb").read()
FLAT = 0x200000
def flat(foff): return foff - FLAT
def foff(f): return f + FLAT

names_flat = 0x01a0147c
mk_flat = 0x01dbede4
num = 264234
banner_idx = 177454
sk_idx = 240026
banners = [0x18000e0, 0x1a01380]

def u32(f): return struct.unpack_from("<i", data, foff(f))[0]

# The names table may have a different actual start than the "approx" found by kptools.
# kptools names offset 0x1a0147c was found via markers guess. Our walk from there consumed
# exactly to markers with 264234 syms — consistent. But num_syms in header might be different.
# Try: find S such that entry at S+banner_idx*4 == banner. Scan wider region.
lo = mk_flat - num*4 - 0x8000
hi = names_flat - 4
print("scan range", hex(lo), hex(hi))
# too wide to brute force naively; instead walk backward from names-4 assuming layout
# [offsets][num_syms u32][names]  (no relative_base between? 6.x has relative_base AFTER offsets)
# Actually kernel layout: kallsyms_offsets, kallsyms_relative_base, kallsyms_num_syms, kallsyms_names...
# so num_syms at names-4 = 0x40829 = 264233. Our walk gave 264234. Off by one — maybe names
# start is one entry late, or num includes something. 0x40829 = 264233, we walked 264234 -> 
# maybe kptools names start is off. Check: walk from names_flat but stop at num_syms.
# Alternatively relative_base is at names-12 = garbage, so layout differs.
# Let's find the offsets table by scanning for a long monotonic run of s32 ending near names.
# Scan from names-0x400000 forward for the longest increasing run.
best = (0, None, None)
run_start = None
prev = None
p = names_flat - num*4 - 0x10000
end = names_flat + 0x100
while p < end:
    v = u32(p) & 0xffffffff
    if prev is not None and v >= prev and v < 0x4000000:
        if run_start is None: run_start = p - 4
    else:
        if run_start is not None:
            ln = (p - run_start)//4
            if ln > best[0]: best = (ln, run_start, p)
        run_start = None
    prev = v
    p += 4
print("longest monotonic s32 run before names:", best[0], hex(best[1]) if best[1] else None, hex(best[2]) if best[2] else None)
if best[1]:
    S = best[1]
    e = u32(S + banner_idx*4) & 0xffffffff
    print("banner entry @run_start:", hex(e))
    # check num
    print("u32 @ names-4:", hex(u32(names_flat-4)&0xffffffff), "run len", best[0], "num walked", num)
# dump 64 bytes before names
print("names-64..names:", data[foff(names_flat-64):foff(names_flat)].hex())
# find where run actually ends
if best[1]:
    S, E = best[1], best[2]
    print("run start flat", hex(S), "end flat", hex(E), "names", hex(names_flat), "gap", hex(names_flat - E))
    # read u64s in gap
    for off in range(E, names_flat, 8):
        print("  gap u64 @%#x:" % off, hex(struct.unpack_from("<Q", data, foff(off))[0]))
    # maybe offsets table ends at E, then relative_base u64, num_syms u32
    vals = [u32(S+4*k)&0xffffffff for k in range((E-S)//4)]
    mono = sum(1 for k in range(len(vals)-1) if vals[k] <= vals[k+1])/(len(vals)-1)
    print("mono", mono, "sk", hex(vals[sk_idx]) if sk_idx < len(vals) else "?")
