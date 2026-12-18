#!/usr/bin/env python3
# Full deflate block-structure walker: lists every block (bfinal, btype, and for
# dynamic blocks the HLIT/HDIST/HCLEN + code-length-code stats, and number of
# symbols decoded until next block). Compares gzip -9 -n vs libdeflate -12 streams
# of the same input. Goal: find the first block where they diverge structurally
# and what feature it uses.
import sys, struct

class BitReader:
    def __init__(self, data, off=0):
        self.d = data; self.pos = off * 8
    def bit(self):
        b = (self.d[self.pos >> 3] >> (self.pos & 7)) & 1
        self.pos += 1
        return b
    def bits(self, n):
        v = 0
        for i in range(n):
            v |= self.bit() << i
        return v

def build_huff(lengths):
    # returns dict (len, code) -> symbol, canonical
    maxlen = max(lengths) if lengths else 0
    bl_count = [0] * (maxlen + 1)
    for l in lengths:
        if l: bl_count[l] += 1
    code = 0
    next_code = [0] * (maxlen + 2)
    for bits_ in range(1, maxlen + 1):
        code = (code + bl_count[bits_ - 1]) << 1
        next_code[bits_] = code
    table = {}
    for sym, l in enumerate(lengths):
        if l:
            table[(l, next_code[l])] = sym
            next_code[l] += 1
    return table, maxlen

def decode(br, table, maxlen):
    code = 0
    for l in range(1, maxlen + 1):
        code = (code << 1) | br.bit()
        if (l, code) in table:
            return table[(l, code)]
    raise ValueError("bad code")

LBASE = [3,4,5,6,7,8,9,10,11,13,15,17,19,23,27,31,35,43,51,59,67,83,99,115,131,163,195,227,258]
LEXT  = [0,0,0,0,0,0,0,0,1,1,1,1,2,2,2,2,3,3,3,3,4,4,4,4,5,5,5,5,0]
DBASE = [1,2,3,4,5,7,9,13,17,25,33,49,65,97,129,193,257,385,513,769,1025,1537,2049,3073,4097,6145,8193,12289,16385,24577]
DEXT  = [0,0,0,0,1,1,2,2,3,3,4,4,5,5,6,6,7,7,8,8,9,9,10,10,11,11,12,12,13,13]
CLORDER = [16,17,18,0,8,7,9,6,10,5,11,4,12,3,13,2,14,1,15]

def walk(data, label, max_blocks=100000):
    br = BitReader(data, 10)  # skip gzip hdr
    blocks = []
    while True:
        start_bit = br.pos
        bfinal = br.bit()
        btype = br.bits(2)
        info = {"bfinal": bfinal, "btype": btype, "bit": start_bit}
        if btype == 0:
            # stored: skip to byte boundary
            br.pos = (br.pos + 7) & ~7
            ln = br.bits(16); nl = br.bits(16)
            br.pos += ln * 8
            info["len"] = ln
        elif btype == 1:
            # fixed huffman
            litlen = [8]*144 + [9]*112 + [7]*24 + [8]*8
            dist = [5]*30
            lt, lmax = build_huff(litlen)
            dt, dmax = build_huff(dist)
            nsym = 0
            while True:
                s = decode(br, lt, lmax)
                nsym += 1
                if s == 256: break
                if s > 256:
                    br.bits(5 + LEXT[s-257] if s-257 < len(LEXT) else 0) if s < 286 else None
                    # length extra + distance
                    li = s - 257
                    br.bits(LEXT[li])
                    ds = decode(br, dt, dmax)
                    br.bits(DEXT[ds])
            info["nsym"] = nsym
        elif btype == 2:
            hlit = br.bits(5) + 257
            hdist = br.bits(5) + 1
            hclen = br.bits(4) + 4
            cl = [0]*19
            for i in range(hclen):
                cl[CLORDER[i]] = br.bits(3)
            clt, clmax = build_huff(cl)
            lens = []
            while len(lens) < hlit + hdist:
                s = decode(br, clt, clmax)
                if s < 16: lens.append(s)
                elif s == 16:
                    r = br.bits(2) + 3
                    lens += [lens[-1]] * r
                elif s == 17:
                    r = br.bits(3) + 3
                    lens += [0] * r
                else:
                    r = br.bits(7) + 11
                    lens += [0] * r
            litlen = lens[:hlit]; dist = lens[hlit:hlit+hdist]
            info.update(hlit=hlit, hdist=hdist, hclen=hclen,
                        max_lit=max(litlen), max_dist=max(dist) if dist else 0,
                        zero_dist=sum(1 for x in dist if x == 0))
            lt, lmax = build_huff(litlen)
            dt, dmax = build_huff(dist) if any(dist) else ({}, 0)
            nsym = 0
            max_sym = 0
            while True:
                s = decode(br, lt, lmax)
                nsym += 1
                if s > max_sym: max_sym = s
                if s == 256: break
                if s > 256:
                    li = s - 257
                    if li < len(LEXT): br.bits(LEXT[li])
                    if dmax:
                        ds = decode(br, dt, dmax)
                        if ds < len(DEXT): br.bits(DEXT[ds])
                        info["max_dist_sym"] = max(info.get("max_dist_sym", 0), ds)
            info["nsym"] = nsym
            info["max_lit_sym"] = max_sym
        else:
            info["btype"] = 3
            blocks.append(info)
            break
        blocks.append(info)
        if bfinal or len(blocks) >= max_blocks:
            break
    print(f"== {label}: {len(blocks)} blocks")
    for b in blocks[:6]:
        print("  ", b)
    if len(blocks) > 6:
        print("   ...")
        print("  ", blocks[-1])
    return blocks

elf_path = sys.argv[1]
import subprocess, tempfile, os
gz = subprocess.run(["gzip", "-9", "-n", "-c", elf_path], capture_output=True).stdout
ld = subprocess.run(["libdeflate-gzip", "-12", "-c", elf_path], capture_output=True).stdout
bg = walk(gz, "gzip -9 -n")
bl = walk(ld, "libdeflate -12")
# find first structural divergence
for i, (a, b) in enumerate(zip(bg, bl)):
    if a["btype"] != b["btype"] or a.get("hlit") != b.get("hlit") or a.get("hdist") != b.get("hdist"):
        print(f"block {i} diverges: gzip={a} libdeflate={b}")
        break
