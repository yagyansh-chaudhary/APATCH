#!/usr/bin/env python3 -I
# Probe 10: find token_table by scanning for 256 consecutive short null-terminated
# printable strings followed by a 512-byte monotonic u16 array (token_index).
import struct, sys

OUT = open("/mnt/c/Users/user/Desktop/apatch/APATCH PORT/porting/scripts/_tmp_probe7.out", "w")
def p(*a):
    s = " ".join(str(x) for x in a)
    print(s); print(s, file=OUT); OUT.flush()

BASE = "/mnt/c/Users/user/Desktop/apatch/APATCH PORT/porting/build/boottest/"
flat = open(BASE + "vmlinux-zstd.elf", "rb").read()
N = len(flat)
p("flat size = 0x%x" % N)

def printable(b):
    return all(32 <= c < 127 for c in b)

# scan for candidate token_index: 256 u16 LE, non-decreasing, first value 0? no,
# token_index[i] = offset of token i within token_table; token_index[0] = 0.
# So look for 512-byte region starting with 00 00 where u16 values are
# non-decreasing, last < 0x4000, and differences equal token lengths (small).
cands = []
for off in range(0x100000, N - 512, 2):
    if flat[off] != 0 or flat[off+1] != 0:
        continue
    prev = 0
    ok = True
    for i in range(1, 256):
        v = struct.unpack_from("<H", flat, off + i*2)[0]
        d = v - prev
        if d < 1 or d > 60:
            ok = False; break
        prev = v
    if ok and prev < 0x4000:
        cands.append(off)
        if len(cands) > 20: break
p("token_index candidates: " + " ".join(hex(c) for c in cands[:20]))

for c in cands:
    # token_index[c] gives cumulative offsets; token_table starts at c - token_index[255] - len(token255)?
    # token_index[i] = offset of token i from table start; table end = c + 512.
    # table start = c - last_index - len(last token). We don't know last token len,
    # but table start s satisfies: reading 256 tokens from s ends at c.
    # token_index values are relative to s. So s = c - token_index[255] - len(token255).
    # Find s by scanning backward from c: for s in [c - 0x4000, c]: read 256 tokens, end must be c.
    for s in range(max(0, c - 0x4000), c):
        toks = []
        q = s
        good = True
        for _ in range(256):
            e = flat.find(b"\x00", q, q + 64)
            if e < 0: good = False; break
            toks.append(flat[q:e]); q = e + 1
        if not good or q != c: continue
        if not all(printable(t) for t in toks): continue
        idx = b"".join(struct.pack("<H", sum(len(t)+1 for t in toks[:k])) for k in range(256))
        if flat[c:c+512] != idx: continue
        p("FOUND token_table [0x%x, 0x%x) token_index at 0x%x" % (s, c, c))
        p("first tokens: %r" % (toks[:8],))
        # markers before s
        m = s
        cnt = 0
        prev = -1
        while m - 4 >= 0x100000:
            v = struct.unpack_from("<I", flat, m - 4)[0]
            if v >= m or v < prev: break
            prev = v; cnt += 1; m -= 4
        p("markers: [0x%x, 0x%x) count=%d last=0x%x" % (m, s, cnt, prev))
        names_end = m
        names_start = names_end - prev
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
        p("names walk: num=%d end=0x%x expect=0x%x banner_idx=%d sk_idx=%d" %
          (num, pos, names_end, banner_idx, sk_idx))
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
        sys.exit(0)
p("nothing found")
OUT.close()
