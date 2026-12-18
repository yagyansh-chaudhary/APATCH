#!/usr/bin/env python3
"""kallsyms resolver v2: locate kallsyms_names by scanning for num_syms whose
following blob parses as num_syms length-prefixed compressed entries ending
exactly at a plausible kallsyms_markers start; then resolve addresses.
Usage: kallsyms_lookup2.py <elf> <hexaddr>..."""
import sys, struct, bisect

def u64(d, o): return struct.unpack_from("<Q", d, o)[0]

def parse_names_at(data, names_off, num):
    q = names_off
    out = []
    for _ in range(num):
        if q >= len(data): return None
        l = data[q]
        if l == 0 or l > 64: return None
        out.append(data[q+1:q+1+l])
        q += 1 + l
    return out, q

def main():
    elf = sys.argv[1]
    targets = [int(a, 16) for a in sys.argv[2:]]
    data = open(elf, "rb").read()
    n = len(data)

    # candidate num_syms: scan 8-aligned u64 in whole file is too slow; kallsyms lives
    # in .rodata/.data file range ~0x1400000..0x2900000. Scan that range.
    found = None
    o = 0x1400000
    end = 0x2900000
    while o < end:
        v = u64(data, o)
        if 0x20000 < v < 0x400000:
            r = parse_names_at(data, o + 8, v)
            if r:
                enc, q = r
                # after names: 1 type byte per sym, then markers (ceil(num/256)*4)
                p = q + v
                nmark = (v + 255) // 256
                p += 4 * nmark
                # then token_table + token_index(512B). token_index last u16 < 0x2000
                if p + 512 <= n:
                    ti = struct.unpack_from("<256H", data, p)
                    if ti[0] == 0 and ti[255] < 0x2000 and all(ti[i] <= ti[i+1] for i in range(255)):
                        found = (o, v, enc, q)
                        break
        o += 8
    if not found:
        print("kallsyms not found"); return 1
    ns_off, num, enc, names_end = found
    print(f"# num_syms={num} at file off {hex(ns_off)}", file=sys.stderr)
    # token table/index right after markers
    nmark = (num + 255) // 256
    p = names_end + num + 4 * nmark
    ti = struct.unpack_from("<256H", data, p)
    tt = p - ti[255]
    tokens = []
    q = tt
    for i in range(256):
        l = data[q]
        tokens.append(data[q+1:q+1+l]); q += 1 + l
    names = [b"".join(tokens[b] for b in e).decode("latin1") for e in enc]
    # relative_base is u64 right before offsets; offsets = num * s32 right before that
    offsets_off = ns_off - 8 - 4 * num
    rel_base = u64(data, offsets_off - 8)
    addrs = [rel_base + struct.unpack_from("<i", data, offsets_off + 4*i)[0] for i in range(num)]
    pairs = sorted(zip(addrs, names))
    sa = [a for a, _ in pairs]
    for t in targets:
        i = bisect.bisect_right(sa, t) - 1
        if i >= 0:
            print(f"0x{t:016x} -> 0x{sa[i]:016x} {pairs[i][1]} (+0x{t-sa[i]:x})")
        else:
            print(f"0x{t:016x} -> below _text")
    return 0

sys.exit(main())
