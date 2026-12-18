#!/usr/bin/env python3
# Compare gzip -9 -n (works) vs libdeflate -12 (fails) streams of the SAME elf,
# and report for EACH block of the libdeflate stream whether it contains any
# of these "suspicious" constructs:
#  - distance code 30/31 (invalid)
#  - length code 286/287 (invalid)
#  - a dynamic block where HDIST==1 and the single dist code has length 1 (edge)
#  - stored block
# Also report the kernel inflate's known quirk: in zlib 1.2.3 inflate.c, there is
# a check "if (state->offset > state->wsize - ..." etc. Hard to port statically.
import sys

LBASE = [3,4,5,6,7,8,9,10,11,13,15,17,19,23,27,31,35,43,51,59,67,83,99,115,131,163,195,227,258]
LEXT  = [0,0,0,0,0,0,0,0,1,1,1,1,2,2,2,2,3,3,3,3,4,4,4,4,5,5,5,5,0]
DBASE = [1,2,3,4,5,7,9,13,17,25,33,49,65,97,129,193,257,385,513,769,1025,1537,2049,3073,4097,6145,8193,12289,16385,24577]
DEXT  = [0,0,0,0,1,1,2,2,3,3,4,4,5,5,6,6,7,7,8,8,9,9,10,10,11,11,12,12,13,13]
CLORDER = [16,17,18,0,8,7,9,6,10,5,11,4,12,3,13,2,14,1,15]

class BR:
    def __init__(self, d, off=0): self.d = d; self.pos = off * 8
    def bit(self):
        b = (self.d[self.pos >> 3] >> (self.pos & 7)) & 1; self.pos += 1; return b
    def bits(self, n):
        v = 0
        for i in range(n): v |= self.bit() << i
        return v

def build(lengths):
    maxlen = max(lengths) if lengths else 0
    bl = [0] * (maxlen + 1)
    for l in lengths:
        if l: bl[l] += 1
    code = 0; nxt = [0] * (maxlen + 2)
    for b in range(1, maxlen + 1):
        code = (code + bl[b - 1]) << 1
        nxt[b] = code
    tab = {}
    for sym, l in enumerate(lengths):
        if l:
            tab[(l, nxt[l])] = sym
            nxt[l] += 1
    return tab, maxlen

def dec(br, tab, maxlen):
    code = 0
    for l in range(1, maxlen + 1):
        code = (code << 1) | br.bit()
        if (l, code) in tab: return tab[(l, code)]
    raise ValueError("bad code at bit %d" % br.pos)

def walk(data, label, max_blocks=3000):
    br = BR(data, 10)
    out = []
    while len(out) < max_blocks:
        start = br.pos
        bfinal = br.bit(); btype = br.bits(2)
        info = {"bit": start, "bfinal": bfinal, "btype": btype}
        if btype == 0:
            br.pos = (br.pos + 7) & ~7
            ln = br.bits(16); br.bits(16); br.pos += ln * 8
            info["len"] = ln
        elif btype in (1, 2):
            if btype == 1:
                litlen = [8]*144 + [9]*112 + [7]*24 + [8]*8
                dist = [5]*30
            else:
                hlit = br.bits(5) + 257; hdist = br.bits(5) + 1; hclen = br.bits(4) + 4
                cl = [0]*19
                for i in range(hclen): cl[CLORDER[i]] = br.bits(3)
                clt, clmax = build(cl)
                lens = []
                while len(lens) < hlit + hdist:
                    s = dec(br, clt, clmax)
                    if s < 16: lens.append(s)
                    elif s == 16: lens += [lens[-1]] * (br.bits(2) + 3)
                    elif s == 17: lens += [0] * (br.bits(3) + 3)
                    else: lens += [0] * (br.bits(7) + 11)
                litlen = lens[:hlit]; dist = lens[hlit:hlit + hdist]
                info.update(hlit=hlit, hdist=hdist, hclen=hclen,
                            ndist_nonzero=sum(1 for x in dist if x))
            lt, lmax = build(litlen)
            dt, dmax = build(dist) if any(dist) else ({}, 0)
            nsym = 0; bad = None
            while True:
                s = dec(br, lt, lmax); nsym += 1
                if s == 256: break
                if s > 285: bad = f"litlen {s}"; break
                if s > 256:
                    li = s - 257
                    if li < len(LEXT): br.bits(LEXT[li])
                    if dmax:
                        ds = dec(br, dt, dmax)
                        if ds > 29: bad = f"dist {ds}"; break
                        if ds < len(DEXT): br.bits(DEXT[ds])
            info.update(nsym=nsym, bad=bad)
        else:
            info["btype"] = 3
            out.append(info); break
        out.append(info)
        if bfinal: break
    return out

a = walk(open(sys.argv[1], "rb").read(), "A")
b = walk(open(sys.argv[2], "rb").read(), "B")
print("A blocks:", len(a), "B blocks:", len(b))
bad_a = [i for i, x in enumerate(a) if x.get("bad")]
bad_b = [i for i, x in enumerate(b) if x.get("bad")]
print("A bad blocks:", bad_a[:10])
print("B bad blocks:", bad_b[:10])
# structural stats
import collections
for name, blocks in (("A", a), ("B", b)):
    c = collections.Counter(x["btype"] for x in blocks)
    print(name, "btype counts:", dict(c))
    # hdist==1 blocks (single distance code)
    hd1 = sum(1 for x in blocks if x.get("hdist") == 1)
    print(name, "hdist==1 blocks:", hd1)
