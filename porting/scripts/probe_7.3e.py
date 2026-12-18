#!/usr/bin/env python3 -I
import struct
base = "/mnt/c/Users/user/Desktop/apatch/APATCH PORT/porting/build/boottest/"
data = open(base + "vmlinux-zstd.elf", "rb").read()
FLAT = 0x200000
def flat(foff): return foff - FLAT
def foff(f): return f + FLAT
def u32(f): return struct.unpack_from("<i", data, foff(f))[0]
def u64(f): return struct.unpack_from("<Q", data, foff(f))[0]

names_flat = 0x01a0147c
mk_flat = 0x01dbede4
tt_flat = 0x1dbfe08
num = 264234
banner_idx = 177454
sk_idx = 240026
banners = [0x18000e0, 0x1a01380]

# Hypothesis: 7.x layout may include kallsyms_seqs_of_names (CONFIG_KALLSYMS_SEQ_OF_NAMES?) 
# or the offsets table sits BEFORE names but not contiguous. Let's find the offsets table
# by looking for the banner flat value 0x18000e0 as an s32 in [mk-0x200000, names]
targets = [b & 0xffffffff for b in banners]
lo, hi = mk_flat, names_flat
hits = []
p = lo & ~3
while p < hi:
    v = u32(p) & 0xffffffff
    if v in targets:
        hits.append(p)
    p += 4
print("banner-valued s32 positions in [mk, names):", [hex(h) for h in hits][:20])

# For each hit at position H, candidate table start S = H - banner_idx*4; verify monotonic + sk bytes
for H in hits[:20]:
    S = H - banner_idx*4
    if S < 0x1000: continue
    vals = [u32(S+4*k)&0xffffffff for k in range(min(num, (H-S)//4 + 2000))]
    n = min(num, len(vals))
    mono = sum(1 for k in range(n-1) if vals[k] <= vals[k+1])/(n-1)
    if mono > 0.99:
        sk = u32(S + sk_idx*4) & 0xffffffff
        print("H=%#x S=%#x mono=%.4f sk=%#x bytes=%s end=%#x" % (H, S, mono, sk, data[foff(sk):foff(sk)+24].hex() if 0 < sk < 0x4000000 else "?", S+num*4))
