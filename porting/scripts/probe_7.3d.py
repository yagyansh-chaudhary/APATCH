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
def u64(f): return struct.unpack_from("<Q", data, foff(f))[0]

# markers end = mk_flat + 0x40a*4 = 0x1dbfe10 == token_table flat start? tt=0x1dbfe08 (8 before)
# print u64/u32 at mk+count*4 area
end_mk = mk_flat + 0x40a*4
print("markers end flat", hex(end_mk), "tt flat", hex(0x1dbfe08))
print("u64 @end_mk-8:", hex(u64(end_mk-8)), "u64 @end_mk:", hex(u64(end_mk)))
print("bytes end_mk-16..end_mk+16:", data[foff(end_mk-16):foff(end_mk+16)].hex())

# Search whole image for u64 == 0xffffffff81000000
pat = struct.pack("<Q", 0xffffffff81000000)
hits = []
i = 0
while len(hits) < 40:
    j = data.find(pat, i)
    if j < 0: break
    hits.append(flat(j)); i = j + 1
print("0xffffffff81000000 u64 hits (flat):", [hex(h) for h in hits])

# num_syms candidates: u32 in [mk-0x100, mk] equal to ~num
for off in range(mk_flat-0x40, mk_flat, 4):
    v = u32(off) & 0xffffffff
    if abs(v - num) < 64:
        print("num_syms cand @%#x = %#x" % (off, v))

# offsets table: search for S in [names-num*4-0x1000, names-num*4+0x1000] matching banner
lo = (names_flat - num*4 - 0x2000) & ~3
hi = names_flat - num*4 + 0x2000
cands = []
for S in range(lo, hi, 4):
    if (u32(S + banner_idx*4) & 0xffffffff) in banners:
        cands.append(S)
print("banner-matching S in tight range:", [hex(c) for c in cands])
# wider: scan S so that S+num*4 within [names-0x100, names+0x100]
lo = (names_flat - num*4 - 0x200) & ~3
hi = names_flat - num*4 + 0x200
cands = [S for S in range(lo, hi, 4) if (u32(S+banner_idx*4)&0xffffffff) in banners]
print("tight:", [hex(c) for c in cands])

# maybe offsets elem size 4 but table not ending at names. Find any S in [names - num*4 - 0x100000, names] step 4 with banner match and monotonic check on a sample
import sys
lo = (names_flat - num*4 - 0x100000) & ~3
hi = names_flat - 4
found = []
p = lo
while p < hi:
    if (u32(p + banner_idx*4) & 0xffffffff) in banners:
        # verify monotonic on first 1000
        ok = True
        prev = u32(p) & 0xffffffff
        for k in range(1, 2000):
            v = u32(p + 4*k) & 0xffffffff
            if v < prev: ok = False; break
            prev = v
        if ok:
            found.append(p)
    p += 4
print("monotonic+banner S:", [hex(x) for x in found][:10])
for S in found[:4]:
    vals = [u32(S+4*k)&0xffffffff for k in range(num)]
    mono = sum(1 for k in range(num-1) if vals[k] <= vals[k+1])/(num-1)
    print("S=%#x mono=%.5f sk=%#x bytes=%s" % (S, mono, vals[sk_idx], data[foff(vals[sk_idx]):foff(vals[sk_idx])+24].hex()))
