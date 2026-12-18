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
num = 264234
banner_idx = 177454
sk_idx = 240026
banners = [0x18000e0, 0x1a01380]

# search banner values in the WHOLE image as s32
for b in banners:
    pat = struct.pack("<I", b)
    hits = []
    i = 0
    while len(hits) < 30:
        j = data.find(pat, i)
        if j < 0: break
        hits.append(flat(j)); i = j+1
    print("banner %#x s32 flat hits:" % b, [hex(h) for h in hits])

# The offsets might be stored as u32 but the banner offset within flat image could differ
# from the "linux_banner offset" kptools found (kptools scans flat). kptools found 0x18000e0 and
# 0x1a01380 in the flat image. But maybe offsets table stores VA-relative-to-base where base
# != phys base... For x86_64 relative base 0xffffffff81000000 with flat base phys 0x1000000:
# offset = VA - 0xffffffff81000000 = phys - 0x1000000 = flat. Same thing.

# Maybe the names start kptools found (0x1a0147c) is wrong (off by some entries), so banner_idx
# maps to a different entry. Walk names from a few candidate starts and find "Dlinux_banner".
tt = foff(0x01dbfe08)
tokens = []
tp = tt
for k in range(256):
    e = data.index(b"\x00", tp)
    tokens.append(data[tp:e].decode("latin1"))
    tp = e + 1
def decomp(p):
    ln = data[p]; p += 1
    if ln > 0x7F:
        ln = (ln & 0x7F) | (data[p] << 7); p += 1
    out = ""
    for k in range(ln):
        t = tokens[data[p + k]]
        out += t[0] if (k == 0 and t) else t
    return out, p + ln

# find true names start: markers last = 0x727473; names size = 0x727473 bytes? markers[i] is offset into names.
# names_start = mk_flat - markers_last  (if markers end at mk). markers are offsets into names table.
mk = foff(mk_flat); mcount = 0x40a
markers = [struct.unpack_from("<I", data, mk + 4*k)[0] for k in range(mcount)]
guess = mk_flat - markers[-1]
print("names start guess from last marker:", hex(guess), "kptools said", hex(names_flat), "diff", hex(names_flat - guess))
# walk from guess
p = foff(guess)
syms = []
while p < mk:
    s, p = decomp(p)
    syms.append(s)
print("walk from guess: num", len(syms), "end==mk:", flat(p) == mk_flat)
bi = [i for i,s in enumerate(syms) if s == "Dlinux_banner"]
si = [i for i,s in enumerate(syms) if s == "Tstart_kernel"]
print("banner idx:", [hex(x) for x in bi], "start_kernel idx:", [hex(x) for x in si])
