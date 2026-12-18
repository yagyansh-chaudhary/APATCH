#!/usr/bin/env python3 -I
# Probe 5: map kallsyms layout in flat WSL2 7.3.0 image. Write results to a file
# under the project (Windows-visible) so output survives.
import struct, sys

OUT = open("/mnt/c/Users/user/Desktop/apatch/APATCH PORT/porting/scripts/_tmp_probe2.out", "w")
def p(*a):
    print(*a); print(*a, file=OUT); OUT.flush()

BASE = "/mnt/c/Users/user/Desktop/apatch/APATCH PORT/porting/build/boottest/"
flat = open(BASE + "vmlinux-zstd.elf", "rb").read()
N = len(flat)
p("flat size = 0x%x" % N)

banner = b"Linux version 7.3.0-10-generic"
blocs = []
i = 0
while True:
    j = flat.find(banner, i)
    if j < 0: break
    blocs.append(j); i = j + 1
p("banner offsets: " + " ".join(hex(x) for x in blocs))

nums = bytes(sum(([ord(str(i)), 0] for i in range(10)), []))
cands = []
i = 0
while True:
    j = flat.find(nums, i)
    if j < 0: break
    cands.append(j); i = j + 1
p("nums-pattern offsets: " + " ".join(hex(x) for x in cands[:20]))

def read_tokens(start, n=256):
    toks = []
    q = start
    for _ in range(n):
        e = flat.find(b"\x00", q)
        if e < 0: return None, None
        toks.append(flat[q:e])
        q = e + 1
    return toks, q

found = None
for c in cands:
    lo = max(0, c - 0x8000)
    for s in range(lo, c + 1):
        toks, end = read_tokens(s)
        if toks is None or end - s > 0x8000: continue
        idx = b"".join(struct.pack("<H", sum(len(t)+1 for t in toks[:k])) for k in range(256))
        if flat[end:end+512] == idx:
            found = (s, end, toks)
            break
    if found: break

if not found:
    p("token_table NOT FOUND")
    sys.exit(0)

s, end, toks = found
p("token_table start=0x%x end=0x%x" % (s, end))
p("first tokens: %r" % (toks[:8],))
p("tokens 240..256: %r" % (toks[240:256],))

# markers: walk backward from token_table start s
m = s
cnt = 0
prev = -1
while m - 4 >= 0x100000:
    v = struct.unpack_from("<I", flat, m - 4)[0]
    if v >= m or v < prev: break
    prev = v
    cnt += 1
    m -= 4
p("markers: start=0x%x count=%d last=0x%x" % (m, cnt, prev))
names_end = m
names_start = names_end - prev if prev > 0 else 0
p("names: [0x%x, 0x%x) size=0x%x" % (names_start, names_end, prev))

num_syms = struct.unpack_from("<I", flat, names_start - 4)[0]
rel_base = struct.unpack_from("<Q", flat, names_start - 12)[0]
p("num_syms=0x%x relative_base=0x%016x" % (num_syms, rel_base))

def decomp(pos):
    length = flat[pos]; pos += 1
    if length > 0x7f:
        length = (length & 0x7f) + (flat[pos] << 7); pos += 1
    out = []
    for _ in range(length):
        out.append(toks[flat[pos]]); pos += 1
    return b"".join(out), pos

pos = names_start
num = 0
banner_idx = -1
sk_idx = -1
while pos < names_end:
    sym, pos = decomp(pos)
    if sym == b"linux_banner" and banner_idx < 0: banner_idx = num
    if sym == b"start_kernel" and sk_idx < 0: sk_idx = num
    num += 1
p("names walk: num=%d end=0x%x banner_idx=%d start_kernel_idx=%d" % (num, pos, banner_idx, sk_idx))

offsets_start = names_start - 12 - num * 4
p("offsets range: [0x%x, 0x%x)" % (offsets_start, names_start - 12))
if banner_idx >= 0:
    e = struct.unpack_from("<i", flat, offsets_start + banner_idx*4)[0]
    p("banner entry=0x%08x expect=0x%x" % (e & 0xffffffff, blocs[-1]))
if sk_idx >= 0:
    e = struct.unpack_from("<i", flat, offsets_start + sk_idx*4)[0] & 0xffffffff
    p("start_kernel entry=0x%08x bytes=%s" % (e, flat[e:e+24].hex()))
OUT.close()
