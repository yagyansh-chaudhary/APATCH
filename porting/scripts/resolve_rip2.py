#!/usr/bin/env python3
"""Resolve addresses via kallsyms: locate num_syms by whole-file scan (u64 N followed
by N clean length-prefixed names), then token_table/token_index, offsets, base.
Usage: resolve_rip2.py <elf> <hexaddr>..."""
import sys, struct, bisect

def main():
    path = sys.argv[1]
    targets = [int(a, 16) for a in sys.argv[2:]]
    data = open(path, "rb").read()
    n = len(data)

    ns_off = None
    num = None
    names_end = None
    o = 0
    while o < n - 8:
        v = struct.unpack_from("<Q", data, o)[0]
        if 0x5000 < v < 0x30000:
            q = o + 8
            ok = True
            cnt = 0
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
                ns_off, num, names_end = o, v, q
                break
        o += 8
    if ns_off is None:
        print("kallsyms num_syms not found", file=sys.stderr)
        return 1
    print(f"num_syms={num} at {hex(ns_off)} names_end={hex(names_end)}", file=sys.stderr)

    # parse names
    enc = []
    q = ns_off + 8
    for _ in range(num):
        l = data[q]
        enc.append(data[q + 1:q + 1 + l])
        q += 1 + l

    # after names: num type bytes, then markers (4*ceil(num/256)), then token_table, then token_index
    nmark = (num + 255) // 256
    p = names_end + num + 4 * nmark
    # find token_index: 256 u16 ti[0]==0 non-decreasing
    ti_off = None
    for d in range(0, 0x40000, 2):
        if p + d + 512 > n:
            break
        ti = struct.unpack_from("<256H", data, p + d)
        if ti[0] == 0 and 0 < ti[255] < 0x10000 and all(ti[i] <= ti[i + 1] for i in range(255)):
            tt = p + d - ti[255]
            if tt < 0:
                continue
            # validate tokens end exactly at p+d
            r = tt
            ok = True
            for i in range(256):
                l = data[r]
                if l == 0 or l > 60:
                    ok = False
                    break
                r += 1 + l
            if ok and r == p + d:
                ti_off = p + d
                break
    if ti_off is None:
        print("token_index not found", file=sys.stderr)
        return 1
    ti = struct.unpack_from("<256H", data, ti_off)
    tt = ti_off - ti[255]
    toks = []
    r = tt
    for i in range(256):
        l = data[r]
        toks.append(data[r + 1:r + 1 + l])
        r += 1 + l
    names = [b"".join(toks[b] for b in e).decode("latin1") for e in enc]

    # offsets: s32 array ending right before num_syms (relative_base u64 right before offsets)
    offsets_off = ns_off - 8 - 4 * num
    rel_base = struct.unpack_from("<Q", data, offsets_off - 8)[0]
    addrs = [rel_base + struct.unpack_from("<i", data, offsets_off + 4 * i)[0] for i in range(num)]
    pairs = sorted(zip(addrs, names))
    sa = [a for a, _ in pairs]
    print(f"rel_base={hex(rel_base)} first={pairs[0][1]}@{hex(pairs[0][0])} last={pairs[-1][1]}@{hex(pairs[-1][0])}", file=sys.stderr)
    for t in targets:
        i = bisect.bisect_right(sa, t) - 1
        if i >= 0:
            print(f"0x{t:016x} -> 0x{sa[i]:016x} {pairs[i][1]} (+0x{t - sa[i]:x})")
        else:
            print(f"0x{t:016x} -> below first symbol 0x{sa[0]:016x}")
    return 0

sys.exit(main())
