#!/usr/bin/env python3 -I
# Probe 9: The real kernel layout for 7.x is:
#   kallsyms_offsets, kallsyms_relative_base, kallsyms_num_syms,
#   kallsyms_names, kallsyms_markers, kallsyms_token_table, kallsyms_token_index
# BUT kallsyms_markers may be ABSENT (CONFIG_KALLSYMS without markers? no, markers
# exist since 4.x). The issue in probe5: markers walk stopped immediately because
# the 4 bytes before token_table aren't a valid marker. Maybe token_table start
# is misdetected by 4 bytes (alignment). Let's find the exact token_table start:
# scan backward from the found position for the true start (256 tokens), then
# find token_index as 512-byte LE u16 sequence immediately after, then markers
# as u32 sequence right before token_table.
import struct, sys

OUT = open("/mnt/c/Users/user/Desktop/apatch/APATCH PORT/porting/scripts/_tmp_probe6.out", "w")
def p(*a):
    s = " ".join(str(x) for x in a)
    print(s); print(s, file=OUT); OUT.flush()

BASE = "/mnt/c/Users/user/Desktop/apatch/APATCH PORT/porting/build/boottest/"
flat = open(BASE + "vmlinux-zstd.elf", "rb").read()
N = len(flat)
p("flat size = 0x%x" % N)

nums_syms = bytes(sum(([ord(str(i)), 0] for i in range(10)), []))
letters_syms = bytes(sum(([ord(chr(ord('a')+i)), 0] for i in range(10)), []))

# find the nums+letters anchor
anchor = None
pos = 0
while pos < N:
    ns = flat.find(nums_syms, pos)
    if ns < 0: break
    num_end = ns + len(nums_syms)
    if num_end + 1 < N and flat[num_end] and flat[num_end+1]:
        letter = num_end
        i = 0
        while letter < N and i < ord('a') - ord('9') - 1:
            if flat[letter] == 0: i += 1
            letter += 1
        if letter < N and flat.find(letters_syms, letter) == letter:
            anchor = ns
            break
    pos = ns + 1
p("anchor (nums) at 0x%x" % anchor)

# token_table start: scan candidates s in [anchor-0x4000, anchor]; read 256 tokens;
# check that the 256th token starts at/after anchor and that token_index (512B LE u16
# cumulative) follows immediately.
def read_tokens(s):
    toks = []
    q = s
    for _ in range(256):
        e = flat.find(b"\x00", q, q + 64)
        if e < 0: return None, None
        toks.append(flat[q:e]); q = e + 1
    return toks, q

best = None
for s in range(max(0, anchor - 0x4000), anchor + 1):
    toks, end = read_tokens(s)
    if toks is None: continue
    if end - s > 0x4000: continue
    # token 0 should be short; check a few tokens look like text
    if not all(0 < len(t) < 50 for t in toks): continue
    idx = b"".join(struct.pack("<H", sum(len(t)+1 for t in toks[:k])) for k in range(256))
    if flat[end:end+512] == idx:
        best = (s, end, toks)
        break
if not best:
    p("no exact token_table/token_index pair found")
    sys.exit(0)
s, end, toks = best
p("token_table: [0x%x, 0x%x)  token_index at 0x%x" % (s, end, end))
p("first tokens: %r" % (toks[:8],))

# markers: 4-byte u32 right before token_table start s
m = s
cnt = 0
prev = -1
vals = []
while m - 4 >= 0x100000:
    v = struct.unpack_from("<I", flat, m - 4)[0]
    if v >= m or v < prev: break
    prev = v; cnt += 1; vals.append(v); m -= 4
p("markers: [0x%x, 0x%x) count=%d last=0x%x" % (m, s, cnt, prev))
names_end = m
names_start = names_end - prev
p("names: [0x%x, 0x%x) size=0x%x" % (names_start, names_end, prev))
num_syms = struct.unpack_from("<I", flat, names_start - 4)[0]
rel_base = struct.unpack_from("<Q", flat, names_start - 12)[0]
p("num_syms=0x%x  relative_base=0x%016x" % (num_syms, rel_base))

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
    p("names walk: num=%d end=0x%x expect=0x%x first=%r banner_idx=%d sk_idx=%d" %
      (num, pos, names_end, [f[:40] for f in first], banner_idx, sk_idx))
except Exception as ex:
    p("walk failed num=%d pos=0x%x: %s" % (num, pos, ex))

offsets_start = names_start - 12 - num_syms * 4
p("offsets: [0x%x, 0x%x)" % (offsets_start, names_start - 12))
blocs = []
i = 0
while True:
    j = flat.find(b"Linux version ", i)
    if j < 0: break
    if chr(flat[j+13]).isdigit() and flat[j+14] == ord('.'):
        blocs.append(j)
    i = j + 1
p("banners: " + " ".join(hex(x) for x in blocs))
if banner_idx >= 0:
    e = struct.unpack_from("<i", flat, offsets_start + banner_idx*4)[0]
    p("linux_banner entry=0x%08x (string at 0x%x)" % (e & 0xffffffff, blocs[-1] if blocs else 0))
if sk_idx >= 0:
    e = struct.unpack_from("<i", flat, offsets_start + sk_idx*4)[0] & 0xffffffff
    p("start_kernel entry=0x%08x" % e)
    p("bytes: %s" % flat[e:e+32].hex())
OUT.close()
