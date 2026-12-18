#!/usr/bin/env python3
"""Locate kallsyms structures in a vmlinux ELF by scanning for the token_index
pattern (256 u16, non-decreasing, ti[0]==0), then back out token_table, names,
num_syms, offsets, relative_base, and resolve addresses given on the command line.
Usage: find_kallsyms.py <elf> [hexaddr ...]"""
import sys, struct, bisect

def main():
    elf = sys.argv[1]
    targets = [int(a, 16) for a in sys.argv[2:]]
    data = open(elf, "rb").read()
    n = len(data)
    hits = []
    o = 0
    while o < n - 512:
        v = struct.unpack_from("<256H", data, o)
        if v[0] == 0 and 0 < v[255] < 0x8000 and all(v[i] <= v[i + 1] for i in range(255)):
            hits.append((o, v[255]))
        o += 2
    print("token_index candidates:", len(hits), file=sys.stderr)
    for ti_off, ti255 in hits:
        tt = ti_off - ti255
        if tt < 0:
            continue
        # parse 256 tokens from tt; must end exactly at ti_off
        p = tt
        ok = True
        tokens = []
        for _ in range(256):
            if p >= n:
                ok = False
                break
            l = data[p]
            if l == 0 or l > 20:
                ok = False
                break
            tokens.append(data[p + 1:p + 1 + l])
            p += 1 + l
        if not ok or p != ti_off:
            continue
        # names blob ends at tt (names | type-bytes | markers | token_table | token_index)
        # walk back: find num_syms u64 such that names parse from ns+8 works and
        # ns+8+namelen+num+4*ceil(num/256) == tt
        for ns in range(tt - 8, tt - 0x40000, -8):
            num = struct.unpack_from("<Q", data, ns)[0]
            if not (0x20000 < num < 0x200000):
                continue
            q = ns + 8
            cnt = 0
            ok2 = True
            while cnt < num:
                if q >= n:
                    ok2 = False
                    break
                l = data[q]
                if l == 0 or l > 64:
                    ok2 = False
                    break
                q += 1 + l
                cnt += 1
            if not ok2:
                continue
            nmark = (num + 255) // 256
            if q + num + 4 * nmark == tt:
                # found!
                enc = []
                q2 = ns + 8
                for _ in range(num):
                    l = data[q2]
                    enc.append(data[q2 + 1:q2 + 1 + l])
                    q2 += 1 + l
                names = [b"".join(tokens[b] for b in e).decode("latin1") for e in enc]
                offsets_off = ns - 8 - 4 * num
                rel_base = struct.unpack_from("<Q", data, offsets_off - 8)[0]
                addrs = [rel_base + struct.unpack_from("<i", data, offsets_off + 4 * i)[0] for i in range(num)]
                pairs = sorted(zip(addrs, names))
                sa = [a for a, _ in pairs]
                print(f"# kallsyms found: num={num} ti={hex(ti_off)}", file=sys.stderr)
                print(f"# sample: {pairs[0][1]} {hex(pairs[0][0])} .. {pairs[-1][1]} {hex(pairs[-1][0])}", file=sys.stderr)
                for t in targets:
                    i = bisect.bisect_right(sa, t) - 1
                    if i >= 0:
                        print(f"0x{t:016x} -> 0x{sa[i]:016x} {pairs[i][1]} (+0x{t - sa[i]:x})")
                    else:
                        print(f"0x{t:016x} -> below first symbol")
                return 0
    print("kallsyms structures not located", file=sys.stderr)
    return 1

sys.exit(main())
