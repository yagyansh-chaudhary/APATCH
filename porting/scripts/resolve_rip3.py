#!/usr/bin/env python3
"""Resolve kernel addresses via kallsyms (6.x layout: num_syms u64, names blob
[len byte = 1 type char + compressed], markers u32[], token_table NUL-terminated
strings, token_index u16[256], all preceded by s32 offsets + relative_base u64).
Usage: resolve_rip3.py <elf> <hexaddr>..."""
import sys, struct, bisect

def main():
    path = sys.argv[1]
    targets = [int(a, 16) for a in sys.argv[2:]]
    data = open(path, "rb").read()
    n = len(data)

    # 1) find num_syms by whole-file scan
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
    q = names_start
    enc = []
    for _ in range(num):
        l = data[q]
        enc.append(data[q + 1:q + 1 + l])
        q += 1 + l
    names_end = q
    print(f"num={num} ns_off={hex(ns_off)} names_end={hex(names_end)}", file=sys.stderr)

    # 2) find token_index: 256 u16 non-decreasing, ti[0]==0, tt=ti_off-ti[255] in names/markers region
    nmark = (num + 255) // 256
    markers_end_min = names_end + 4 * nmark
    ti_off = None
    o = markers_end_min
    while o < n - 512:
        ti = struct.unpack_from("<256H", data, o)
        if ti[0] == 0 and 0 < ti[255] < 8192 and all(ti[i] <= ti[i + 1] for i in range(255)):
            tt = o - ti[255]
            if names_end <= tt:
                # validate: tt is start of NUL-separated token strings; token i at tt+ti[i]
                ok = True
                for i in range(256):
                    s = tt + ti[i]
                    e = data.find(b"\x00", s)
                    if e < 0 or e - s > 60:
                        ok = False
                        break
                if ok:
                    ti_off = o
                    break
        o += 1
    if ti_off is None:
        print("token_index not found", file=sys.stderr)
        return 1
    ti = struct.unpack_from("<256H", data, ti_off)
    tt = ti_off - ti[255]
    toks = []
    for i in range(256):
        s = tt + ti[i]
        e = data.find(b"\x00", s)
        toks.append(data[s:e])
    # decode names: entry = type char + compressed bytes
    names = []
    for e in enc:
        typ = chr(e[0])
        comp = e[1:]
        try:
            nm = b"".join(toks[b] for b in comp).decode("latin1")
        except Exception:
            nm = "?"
        names.append((typ, nm))
    # offsets before num_syms
    offsets_off = ns_off - 8 - 4 * num
    rel_base = struct.unpack_from("<Q", data, offsets_off - 8)[0]
    addrs = [rel_base + struct.unpack_from("<i", data, offsets_off + 4 * i)[0] for i in range(num)]
    pairs = sorted(zip(addrs, names))
    sa = [a for a, _ in pairs]
    print(f"rel_base={hex(rel_base)} first={pairs[0][1][1]}@{hex(pairs[0][0])} last={pairs[-1][1][1]}@{hex(pairs[-1][0])}", file=sys.stderr)
    for t in targets:
        i = bisect.bisect_right(sa, t) - 1
        if i >= 0:
            print(f"0x{t:016x} -> 0x{sa[i]:016x} {pairs[i][1][0]} {pairs[i][1][1]} (+0x{t - sa[i]:x})")
        else:
            print(f"0x{t:016x} -> below first 0x{sa[0]:016x}")
    return 0

sys.exit(main())
