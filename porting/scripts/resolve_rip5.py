#!/usr/bin/env python3
"""Resolve kernel addresses via kallsyms. Strategy: find the kallsyms_offsets s32
ascending run (longest in file), then relative_base u64 + num_syms u64 right
after it, then names blob, then markers/token_table/token_index. Decode and
resolve. Usage: resolve_rip5.py <elf> <hexaddr>..."""
import sys, struct, bisect

def main():
    path = sys.argv[1]
    targets = [int(a, 16) for a in sys.argv[2:]]
    data = open(path, "rb").read()
    n = len(data)

    # 1) longest ascending s32 run with values in [0, 0x2000000)
    best = (0, 0, 0)
    o = 0
    while o < n - 4:
        v = struct.unpack_from("<i", data, o)[0]
        if 0 <= v < 0x2000000:
            cnt = 1
            q = o + 4
            prev = v
            while q < n - 4:
                v2 = struct.unpack_from("<i", data, q)[0]
                if prev < v2 < 0x2000000:
                    cnt += 1
                    prev = v2
                    q += 4
                else:
                    break
            if cnt > best[0]:
                best = (cnt, o, q)
            o = max(q, o + 4)
        else:
            o += 4
    cnt, start, end = best
    print(f"offsets run: {cnt} entries {hex(start)}..{hex(end)}", file=sys.stderr)
    if cnt < 1000:
        print("no offsets", file=sys.stderr)
        return 1
    num = cnt
    # 2) rel_base and num_syms u64 after the run (try padded/unpadded)
    for pad in (0, 4):
        p = end + pad
        if p + 16 > n:
            continue
        rb = struct.unpack_from("<Q", data, p)[0]
        ns = struct.unpack_from("<Q", data, p + 8)[0]
        if 0xffffffff80000000 <= rb <= 0xffffffff90000000 and ns == num:
            rel_base = rb
            names_start = p + 16
            print(f"rel_base={hex(rb)} num={ns} pad={pad}", file=sys.stderr)
            break
    else:
        print("rel_base/num_syms not found after run", file=sys.stderr)
        return 1

    # 3) parse names: entries = len byte + len bytes (len includes type char)
    enc = []
    q = names_start
    ok = True
    for _ in range(num):
        if q >= n:
            ok = False
            break
        l = data[q]
        if l == 0 or l > 64:
            ok = False
            break
        enc.append(data[q + 1:q + 1 + l])
        q += 1 + l
    if not ok:
        print(f"names parse failed at {hex(q)}", file=sys.stderr)
        return 1
    names_end = q
    # 4) markers: ceil(num/256) u32, then token_table (NUL strings), then token_index u16[256]
    nmark = (num + 255) // 256
    # find ti: scan after markers for 256 u16 nondec ti[0]==0 with tt+ti[255]==ti_off
    sol = None
    base = names_end + 4 * nmark
    for ti_off in range(base, min(base + 4096, n - 512), 2):
        ti = struct.unpack_from("<256H", data, ti_off)
        if ti[0] == 0 and 0 < ti[255] < 4096 and all(ti[i] <= ti[i + 1] for i in range(255)):
            tt = ti_off - ti[255]
            if names_end <= tt <= base + 64:
                sol = (tt, ti)
                break
    if not sol:
        print("token_index not found", file=sys.stderr)
        return 1
    tt, ti = sol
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
    addrs = [rel_base + struct.unpack_from("<i", data, start + 4 * i)[0] for i in range(num)]
    pairs = sorted(zip(addrs, names))
    sa = [a for a, _ in pairs]
    print(f"first={pairs[0][1][1]}@{hex(pairs[0][0])} last={pairs[-1][1][1]}@{hex(pairs[-1][0])}", file=sys.stderr)
    # sanity: look for start_kernel
    sk = [p for p in pairs if p[1][1] == "start_kernel"]
    if sk:
        print(f"sanity: start_kernel @ {hex(sk[0][0])}", file=sys.stderr)
    for t in targets:
        i = bisect.bisect_right(sa, t) - 1
        if i >= 0:
            print(f"0x{t:016x} -> 0x{sa[i]:016x} {pairs[i][1][0]} {pairs[i][1][1]} (+0x{t - sa[i]:x})")
        else:
            print(f"0x{t:016x} -> below first 0x{sa[0]:016x}")
    return 0

sys.exit(main())
