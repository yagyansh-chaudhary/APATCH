#!/usr/bin/env python3 -I
# Probe 7: walk kallsyms_names using the token table discovered by kptools'
# own find_token_table algorithm (nums pattern "0\01\0..." + letters pattern),
# then verify names/markers and the derived offsets table, and locate
# start_kernel + linux_banner entries.
import struct, sys

OUT = open("/mnt/c/Users/user/Desktop/apatch/APATCH PORT/porting/scripts/_tmp_probe4.out", "w")
def p(*a):
    s = " ".join(str(x) for x in a)
    print(s); print(s, file=OUT); OUT.flush()

BASE = "/mnt/c/Users/user/Desktop/apatch/APATCH PORT/porting/build/boottest/"
flat = open(BASE + "vmlinux-zstd.elf", "rb").read()
N = len(flat)
p("flat size = 0x%x" % N)

nums_syms = bytes(sum(([ord(str(i)), 0] for i in range(10)), []))
letters_syms = bytes(sum(([ord(chr(ord('a')+i)), 0] for i in range(10)), []))

def find_token_table():
    pos = 0
    while pos < N:
        num_start = flat.find(nums_syms, pos)
        if num_start < 0: return None
        num_end = num_start + len(nums_syms)
        if not flat[num_end] or not flat[num_end+1]:
            pos = num_start + 1; continue
        letter = num_end
        i = 0
        while letter < N and i < ord('a') - ord('9') - 1:
            if flat[letter] == 0: i += 1
            letter += 1
        if flat.find(letters_syms, letter) != letter:
            pos = num_start + 1; continue
        # found nums+letters; walk backward to start (count '0'+1 = 49 nulls)
        p0 = num_start
        i = 0
        while p0 > 0 and i < ord('0') + 1:
            p0 -= 1
            if flat[p0] == 0: i += 1
        offset = ((p0 + 2) + 3) & ~3
        return offset
    return None

tok = find_token_table()
p("token_table offset: 0x%x" % tok)
p("bytes at token_table: %r" % flat[tok:tok+60])

toks = []
q = tok
for i in range(256):
    e = flat.index(b"\x00", q)
    toks.append(flat[q:e])
    q = e + 1
p("256 tokens end at 0x%x ; toks[0:6]=%r ; toks[240:256]=%r" % (q, toks[:6], toks[240:256]))

idx = b"".join(struct.pack("<H", sum(len(t)+1 for t in toks[:k])) for k in range(256))
ti = flat.find(idx)
p("token_index at 0x%x" % ti)

# markers: end at token_table start (tok). walk backward 4-byte entries.
m = tok
cnt = 0
prev = -1
while m - 4 >= 0x100000:
    v = struct.unpack_from("<I", flat, m - 4)[0]
    if v >= m or v < prev: break
    prev = v; cnt += 1; m -= 4
p("markers: [0x%x, 0x%x) count=%d last=0x%x" % (m, tok, cnt, prev))
names_end = m
names_start = names_end - prev
p("names: [0x%x, 0x%x) size=0x%x" % (names_start, names_end, prev))
p("num_syms @names-4 = 0x%x" % struct.unpack_from("<I", flat, names_start-4)[0])
p("relative_base @names-12 = 0x%016x" % struct.unpack_from("<Q", flat, names_start-12)[0])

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
first = []
while pos < names_end:
    sym, pos = decomp(pos)
    if num < 3: first.append(sym)
    if sym == b"linux_banner" and banner_idx < 0: banner_idx = num
    if sym == b"start_kernel" and sk_idx < 0: sk_idx = num
    num += 1
p("names walk: num=%d end=0x%x (names_end=0x%x) first=%r banner_idx=%d sk_idx=%d" %
  (num, pos, names_end, first, banner_idx, sk_idx))

offsets_end = names_start - 12
offsets_start = offsets_end - num * 4
p("offsets: [0x%x, 0x%x)" % (offsets_start, offsets_end))
blocs = []
i = 0
while True:
    j = flat.find(b"Linux version 7.3.0-10-generic", i)
    if j < 0: break
    blocs.append(j); i = j + 1
p("banner string offsets: " + " ".join(hex(x) for x in blocs))
if banner_idx >= 0:
    e = struct.unpack_from("<i", flat, offsets_start + banner_idx*4)[0]
    p("linux_banner offsets entry = 0x%08x" % (e & 0xffffffff))
if sk_idx >= 0:
    e = struct.unpack_from("<i", flat, offsets_start + sk_idx*4)[0] & 0xffffffff
    p("start_kernel entry = 0x%08x" % e)
    p("start_kernel bytes: %s" % flat[e:e+32].hex())
OUT.close()
