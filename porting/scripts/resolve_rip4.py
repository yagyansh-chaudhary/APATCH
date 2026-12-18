#!/usr/bin/env python3
"""Resolve kernel addresses via kallsyms in a 6.x vmlinux ELF.
Locates num_syms by whole-file scan, then markers/token_table/token_index by
consistency search, then offsets + relative_base, and resolves addresses.
Usage: resolve_rip4.py <elf> <hexaddr>..."""
import sys, struct, bisect

def main():
    path = sys.argv[1]
    targets = [int(a, 16) for a in sys.argv[2:]]
    data = open(path, "rb").read()
    n = len(data)

    ns_off = num = None
    o = 0
    while o < n - 8:
        v = struct.unpack_from("<Q", data, o)[0]
        if 0x5000 < v < 0x30000:
            q = o + 8
            cnt = 0
            ok = True
            while cnt < v:
                if q >= n:
                    ok = False
                    break
                l = data[q]
                if l == 0 or l > 64:
                    ok = False
                    break
                q += 1 + l
                cnt += 1
            if ok and cnt == v:
                ns_off, num = o, v
                break
        o += 8
    if ns_off is None:
        print("num_syms not found", file=sys.stderr)
        return 1
    names_start = ns_off + 8
    enc = []
    q = names_start
    for _ in range(num):
        l = data[q]
        enc.append(data[q + 1:q + 1 + l])
        q += 1 + l
    names_end = q

    # find (nmark, ti_off) consistent: ti 256 u16 nondec ti[0]==0, tt = names_end + 4*nmark, tt + ti[255] == ti_off
    sol = None
    for nmark in range((num // 256) - 8, (num // 256) + 16):
        tt = names_end + 4 * nmark
        for ti_off in range(tt + 100, min(tt + 2000, n - 512), 2):
            ti = struct.unpack_from("<256H", data, ti_off)
            if ti[0] == 0 and ti[255] == ti_off - tt and all(ti[i] <= ti[i + 1] for i in range(255)):
                sol = (nmark, tt, ti_off, ti)
                break
        if sol:
            break
    if not sol:
        print("token structures not found", file=sys.stderr)
        return 1
    nmark, tt, ti_off, ti = sol
    toks = []
    for i in range(256):
        s = tt + ti[i]
        e = data.find(b"\x00", s)
        toks.append(data[s:e])
    names = []
    for e in enc:
        typ = chr(e[0])
        comp = e[1:]
        try:
            nm = b"".join(toks[b] for b in comp).decode("latin1")
        except Exception:
            nm = "?"
        names.append((typ, nm))

    # offsets: s32 array of num entries; relative_base u64 right before it; the whole block ends at ns_off
    offsets_off = ns_off - 8 - 4 * num
    rel_base = struct.unpack_from("<Q", data, offsets_off - 8)[0]
    # validate: rel_base should be a kernel text-ish address
    if not (0xffffffff80000000 <= rel_base <= 0xffffffff90000000):
        # search nearby for a u64 in that range within 4KB before ns_off
        pat_lo, pat_hi = 0xffffffff80000000, 0xffffffff90000000
        found = None
        for c in range(ns_off - 0x1000, ns_off - 8, 8):
            v = struct.unpack_from("<Q", data, c)[0]
            if pat_lo <= v <= pat_hi:
                found = c
                break
        if found is not None:
            rel_base = struct.unpack_from("<Q", data, found)[0]
            offsets_off = found + 8
    addrs = [rel_base + struct.unpack_from("<i", data, offsets_off + 4 * i)[0] for i in range(num)]
    pairs = sorted(zip(addrs, names))
    sa = [a for a, _ in pairs]
    print(f"num={num} rel_base={hex(rel_base)}", file=sys.stderr)
    print(f"first={pairs[0][1][1]}@{hex(pairs[0][0])} last={pairs[-1][1][1]}@{hex(pairs[-1][0])}", file=sys.stderr)
    for t in targets:
        i = bisect.bisect_right(sa, t) - 1
        if i >= 0:
            print(f"0x{t:016x} -> 0x{sa[i]:016x} {pairs[i][1][0]} {pairs[i][1][1]} (+0x{t - sa[i]:x})")
        else:
            print(f"0x{t:016x} -> below first 0x{sa[0]:016x}")
    return 0

sys.exit(main())
