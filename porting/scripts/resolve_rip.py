#!/usr/bin/env python3
"""Resolve kernel addresses to symbols using kallsyms embedded in a vmlinux ELF.
Heuristic: find the kallsyms_offsets s32 ascending run; the layout after it is
relative_base(u64), num_syms(u64), names, types, markers, token_table, token_index.
Usage: resolve_rip.py <elf> <hexaddr>..."""
import sys, struct, bisect

def main():
    path = sys.argv[1]
    targets = [int(a, 16) for a in sys.argv[2:]]
    data = open(path, "rb").read()
    n = len(data)

    # 1) find longest ascending s32 run with values in [0, 0x4000000)
    best = (0, 0, 0)  # count, start, end
    o = 0
    while o < n - 4:
        v = struct.unpack_from("<i", data, o)[0]
        if 0 <= v < 0x4000000:
            cnt = 1
            q = o + 4
            prev = v
            while q < n - 4:
                v2 = struct.unpack_from("<i", data, q)[0]
                if prev < v2 < 0x4000000:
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
    print(f"offsets run: count={cnt} start={hex(start)} end={hex(end)}", file=sys.stderr)
    if cnt < 1000:
        print("no kallsyms offsets found", file=sys.stderr)
        return 1

    # 2) after the offsets array (padded to 8), expect relative_base, num_syms
    p = (end + 7) & ~7
    rel_base = struct.unpack_from("<Q", data, p)[0]
    num = struct.unpack_from("<Q", data, p + 8)[0]
    print(f"rel_base={hex(rel_base)} num_syms={num}", file=sys.stderr)
    if not (0x8000 < num < 0x40000):
        # try without padding
        rel_base = struct.unpack_from("<Q", data, end)[0]
        num = struct.unpack_from("<Q", data, end + 8)[0]
        print(f"retry unpadded: rel_base={hex(rel_base)} num_syms={num}", file=sys.stderr)
    names_off = p + 16
    # parse names
    q = names_off
    enc = []
    for _ in range(num):
        if q >= n:
            print("names parse overrun", file=sys.stderr)
            return 1
        l = data[q]
        if l == 0 or l > 64:
            print(f"names parse fail at {hex(q)} l={l}", file=sys.stderr)
            return 1
        enc.append(data[q + 1:q + 1 + l])
        q += 1 + l
    # markers + token_table + token_index
    nmark = (num + 255) // 256
    ti_off = q + num + 4 * nmark
    # token_table length unknown; token_index is 256 u16 with ti[0]==0
    # scan forward for ti
    found_ti = None
    for d in range(0, 0x20000, 2):
        if ti_off + d + 512 > n:
            break
        ti = struct.unpack_from("<256H", data, ti_off + d)
        if ti[0] == 0 and 0 < ti[255] < 0x8000 and all(ti[i] <= ti[i + 1] for i in range(255)):
            found_ti = ti_off + d
            break
    if found_ti is None:
        print("token_index not found after names", file=sys.stderr)
        return 1
    ti = struct.unpack_from("<256H", data, found_ti)
    tt = found_ti - ti[255]
    toks = []
    r = tt
    for i in range(256):
        l = data[r]
        toks.append(data[r + 1:r + 1 + l])
        r += 1 + l
    names = [b"".join(toks[b] for b in e).decode("latin1") for e in enc]
    addrs = [rel_base + struct.unpack_from("<i", data, start + 4 * i)[0] for i in range(num)]
    pairs = sorted(zip(addrs, names))
    sa = [a for a, _ in pairs]
    print(f"symbols: {pairs[0][1]} {hex(pairs[0][0])} .. {pairs[-1][1]} {hex(pairs[-1][0])}", file=sys.stderr)
    for t in targets:
        i = bisect.bisect_right(sa, t) - 1
        if i >= 0:
            print(f"0x{t:016x} -> 0x{sa[i]:016x} {pairs[i][1]} (+0x{t - sa[i]:x})")
        else:
            print(f"0x{t:016x} -> below first symbol")
    return 0

sys.exit(main())
