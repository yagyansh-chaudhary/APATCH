#!/usr/bin/env python3 -I
# Probe 8: full kallsyms mapping of the flat WSL2 7.3.0 image using the real
# layout: [offsets][relative_base][num_syms][names][markers][token_table][token_index]
# Anchor: token_table found via nums+letters pattern; walk markers backward;
# names end at markers start; num_syms/relative_base right before names.
import struct, sys

OUT = open("/mnt/c/Users/user/Desktop/apatch/APATCH PORT/porting/scripts/_tmp_probe5.out", "w")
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
        if num_end + 1 >= N or (not flat[num_end] or not flat[num_end+1]):
            pos = num_start + 1; continue
        letter = num_end
        i = 0
        while letter < N and i < ord('a') - ord('9') - 1:
            if flat[letter] == 0: i += 1
            letter += 1
        if letter >= N or flat.find(letters_syms, letter) != letter:
            pos = num_start + 1; continue
        p0 = num_start
        i = 0
        while p0 > 0 and i < ord('0') + 1:
            p0 -= 1
            if flat[p0] == 0: i += 1
        return ((p0 + 2) + 3) & ~3
    return None

tok = find_token_table()
p("token_table offset: 0x%x" % tok)
toks = []
q = tok
for i in range(256):
    e = flat.index(b"\x00", q)
    toks.append(flat[q:e]); q = e + 1
p("token_table end (token_index should start here): 0x%x" % q)
idx = b"".join(struct.pack("<H", sum(len(t)+1 for t in toks[:k])) for k in range(256))
p("token_index match at end: %s" % (flat[q:q+512] == idx))
p("first tokens: %r" % (toks[:6],))

# markers end at token_table start. Walk backward: 4-byte entries, non-decreasing
# forward, each < markers_start (they are offsets into names).
m = tok
cnt = 0
prev = -1
while m - 4 >= 0x100000:
    v = struct.unpack_from("<I", flat, m - 4)[0]
    if v >= m - 4 or v < prev: break
    prev = v; cnt += 1; m -= 4
p("markers: [0x%x, 0x%x) count=%d last_marker=0x%x" % (m, tok, cnt, prev))
names_end = m
names_start = names_end - prev
p("names: [0x%x, 0x%x) size=0x%x" % (names_start, names_end, prev))
num_syms = struct.unpack_from("<I", flat, names_start - 4)[0]
rel_base = struct.unpack_from("<Q", flat, names_start - 12)[0]
p("num_syms=0x%x (%d)  relative_base=0x%016x" % (num_syms, num_syms, rel_base))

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
try:
    while pos < names_end:
        sym, pos = decomp(pos)
        if num < 3: first.append(sym)
        if sym == b"linux_banner" and banner_idx < 0: banner_idx = num
        if sym == b"start_kernel" and sk_idx < 0: sk_idx = num
        num += 1
    p("names walk: num=%d end=0x%x (expect 0x%x) first=%r banner_idx=%d sk_idx=%d" %
      (num, pos, names_end, first, banner_idx, sk_idx))
except Exception as ex:
    p("walk failed at num=%d pos=0x%x: %s" % (num, pos, ex))

offsets_end = names_start - 12
offsets_start = offsets_end - num_syms * 4
p("offsets: [0x%x, 0x%x) num_syms*4=0x%x" % (offsets_start, offsets_end, num_syms*4))
blocs = []
i = 0
while True:
    j = flat.find(b"Linux version ", i)
    if j < 0: break
    if flat[j+13:j+15].isdigit() if False else (chr(flat[j+13]).isdigit() and flat[j+14] == ord('.')):
        blocs.append(j)
    i = j + 1
p("banner offsets: " + " ".join(hex(x) for x in blocs))
if banner_idx >= 0:
    e = struct.unpack_from("<i", flat, offsets_start + banner_idx*4)[0]
    p("linux_banner entry=0x%08x (banner string at 0x%x)" % (e & 0xffffffff, blocs[-1] if blocs else -1))
if sk_idx >= 0:
    e = struct.unpack_from("<i", flat, offsets_start + sk_idx*4)[0] & 0xffffffff
    p("start_kernel entry=0x%08x" % e)
    p("start_kernel first 32 bytes: %s" % flat[e:e+32].hex())
OUT.close()
