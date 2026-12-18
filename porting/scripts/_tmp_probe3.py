#!/usr/bin/env python3 -I
# Probe 6: verify the kallsyms offsets kptools found (names=0x01a0147c,
# markers=[0x01dbede4,0x01dbfe10), token_table=0x01dbfe08) directly in the flat
# image, and walk the names table using the token table at 0x01dbfe08.
import struct, sys

OUT = open("/mnt/c/Users/user/Desktop/apatch/APATCH PORT/porting/scripts/_tmp_probe3.out", "w")
def p(*a):
    print(*a); print(*a, file=OUT); OUT.flush()

BASE = "/mnt/c/Users/user/Desktop/apatch/APATCH PORT/porting/build/boottest/"
flat = open(BASE + "vmlinux-zstd.elf", "rb").read()
N = len(flat)
p("flat size = 0x%x" % N)

NAMES = 0x01a0147c
MARKERS = 0x01dbede4
MARKERS_END = 0x01dbfe10
TOK = 0x01dbfe08
TOKIDX = 0x01dc01c0

p("bytes at names-12..names: %s" % flat[NAMES-12:NAMES].hex())
p("num_syms field (names-4): 0x%x" % struct.unpack_from("<I", flat, NAMES-4)[0])
p("relative_base (names-12, 8B): 0x%016x" % struct.unpack_from("<Q", flat, NAMES-12)[0])
p("bytes at TOK: %r" % flat[TOK:TOK+40])
p("bytes at TOKIDX: %s" % flat[TOKIDX:TOKIDX+32].hex())
p("bytes at MARKERS: %s" % flat[MARKERS:MARKERS+32].hex())
p("bytes at MARKERS_END-16: %s" % flat[MARKERS_END-16:MARKERS_END].hex())
p("bytes at TOK-16: %s" % flat[TOK-16:TOK].hex())

# read 256 tokens from TOK
toks = []
q = TOK
ok = True
for i in range(256):
    e = flat.find(b"\x00", q, TOK + 0x4000)
    if e < 0: ok = False; break
    toks.append(flat[q:e])
    q = e + 1
p("tokens readable: %s, end=0x%x, first 8: %r, tokens[48:56]: %r" % (ok, q, toks[:8], toks[48:56]))

# verify token_index at TOKIDX matches cumulative lengths
if ok:
    exp = b"".join(struct.pack("<H", sum(len(t)+1 for t in toks[:k])) for k in range(256))
    p("token_index match at 0x%x: %s" % (TOKIDX, flat[TOKIDX:TOKIDX+512] == exp))

def decomp(pos):
    length = flat[pos]; pos += 1
    if length > 0x7f:
        length = (length & 0x7f) + (flat[pos] << 7); pos += 1
    out = []
    for _ in range(length):
        out.append(toks[flat[pos]]); pos += 1
    return b"".join(out), pos

if ok:
    pos = NAMES
    num = 0
    banner_idx = -1
    sk_idx = -1
    samples = []
    try:
        while pos < MARKERS_END:
            sym, pos = decomp(pos)
            if num < 3: samples.append(sym)
            if sym == b"linux_banner" and banner_idx < 0: banner_idx = num
            if sym == b"start_kernel" and sk_idx < 0: sk_idx = num
            num += 1
        p("walk OK: num=%d end=0x%x first=%r banner_idx=%d sk_idx=%d" % (num, pos, samples, banner_idx, sk_idx))
    except Exception as ex:
        p("walk FAILED at num=%d pos=0x%x: %s ; first=%r" % (num, pos, ex, samples))
        p("bytes at fail pos: %s" % flat[pos:pos+32].hex())
OUT.close()
