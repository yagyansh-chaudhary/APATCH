#!/usr/bin/env python3
"""Scan a vmlinux ELF for kallsyms num_syms: a u64 N in plausible range whose
following N length-prefixed entries parse cleanly and are followed by N type
bytes + markers + a valid token_index. Resolves given addresses."""
import sys, struct, bisect

def main():
    path = sys.argv[1]
    targets = [int(a, 16) for a in sys.argv[2:]]
    data = open(path, "rb").read()
    n = len(data)
    o = 0
    found = 0
    while o < n - 8:
        v = struct.unpack_from("<Q", data, o)[0]
        if 0x8000 < v < 0x40000:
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
            if ok:
                # type bytes + markers + token_index
                nmark = (v + 255) // 256
                p = q + v + 4 * nmark
                ti_off = None
                for d in range(0, 128, 2):
                    if p + d + 512 > n:
                        break
                    ti = struct.unpack_from("<256H", data, p + d)
                    if ti[0] == 0 and 0 < ti[255] < 0x8000 and all(ti[i] <= ti[i+1] for i in range(255)):
                        tt = p + d - ti[255]
                        if tt < 0:
                            continue
                        r = tt
                        ok2 = True
                        toks = []
                        for i in range(256):
                            if r >= n:
                                ok2 = False
                                break
                            l = data[r]
                            if l == 0 or l > 20:
                                ok2 = False
                                break
                            toks.append(data[r+1:r+1+l])
                            r += 1 + l
                        if ok2 and r == p + d:
                            ti_off = p + d
                            break
                if ti_off is not None:
                    print(f"FOUND num_syms={v} at {hex(o)} ti={hex(ti_off)}", file=sys.stderr)
                    # rebuild names
                    enc = []
                    q2 = o + 8
                    for _ in range(v):
                        l = data[q2]
                        enc.append(data[q2+1:q2+1+l])
                        q2 += 1 + l
                    ti = struct.unpack_from("<256H", data, ti_off)
                    tt = ti_off - ti[255]
                    toks = []
                    r = tt
                    for i in range(256):
                        l = data[r]
                        toks.append(data[r+1:r+1+l])
                        r += 1 + l
                    names = [b"".join(toks[b] for b in e).decode("latin1") for e in enc]
                    offsets_off = o - 8 - 4 * v
                    rel_base = struct.unpack_from("<Q", data, offsets_off - 8)[0]
                    addrs = [rel_base + struct.unpack_from("<i", data, offsets_off + 4*i)[0] for i in range(v)]
                    pairs = sorted(zip(addrs, names))
                    sa = [a for a, _ in pairs]
                    print(f"sample: {pairs[0][1]} {hex(pairs[0][0])} .. {pairs[-1][1]} {hex(pairs[-1][0])}", file=sys.stderr)
                    for t in targets:
                        i = bisect.bisect_right(sa, t) - 1
                        if i >= 0:
                            print(f"0x{t:016x} -> 0x{sa[i]:016x} {pairs[i][1]} (+0x{t-sa[i]:x})")
                        else:
                            print(f"0x{t:016x} -> below first")
                    found += 1
                    if found >= 1:
                        return 0
        o += 8
    print("not found", file=sys.stderr)
    return 1

sys.exit(main())
