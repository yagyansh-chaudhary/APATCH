#!/usr/bin/env python3
"""Minimal kallsyms resolver for a vmlinux ELF: finds kallsyms_* blobs and maps
an address to the nearest preceding symbol. Usage: kallsyms_lookup.py <elf> <addr-hex>..."""
import sys, struct, re

def find(data, needle):
    return data.find(needle)

def u64(d, o): return struct.unpack_from("<Q", d, o)[0]
def u32(d, o): return struct.unpack_from("<I", d, o)[0]

def main():
    elf, addrs = sys.argv[1], sys.argv[2:]
    data = open(elf, "rb").read()

    # Locate kallsyms_markers: sequence of u32 offsets... simpler approach:
    # kallsyms_offsets/relative_base, kallsyms_relative_base, kallsyms_num_syms,
    # kallsyms_names, kallsyms_markers, kallsyms_token_table, kallsyms_token_index.
    # Heuristic used by many scripts: find kallsyms_token_table by searching for
    # the token_index pattern is fragile. Instead scan .rodata-ish region for the
    # num_syms followed shortly by names blob: too fragile.
    # Robust-enough approach: kallsyms_names is a blob of length-prefixed compressed
    # symbol names; kallsyms_num_syms (u64) precedes it at some 8-alignment.
    # We search for the token_table by its known structure: 256 u16 offsets.
    # Practical approach: find "kallsyms_seqs_of_names"? Not present.
    # Use the markers array: num_syms/256 entries of u32 offsets into names blob.
    # Simplest reliable: locate num_syms as a u64 whose value N satisfies:
    # names blob starts at num_syms_addr+8 and parses as N length-prefixed tokens.
    best = None
    for m in re.finditer(rb"\x00", data[:0x3000000]):
        pass
    # scan candidate offsets for num_syms: every 8 bytes in the whole file is too much;
    # kallsyms data lives in .rodata/.data region. Restrict scan to a window around
    # the token table. Find token_index first: 256 u16 values, first is 0, strictly
    # increasing, last < len(token_table). Scan for that pattern.
    ti = None
    n = len(data)
    # scan at 2-byte alignment in rodata range (file offsets 0x1400000..0x1a90000)
    start, end = 0x1400000, 0x1b00000
    o = start
    while o < end:
        vals = struct.unpack_from("<256H", data, o)
        if vals[0] == 0 and all(vals[i] <= vals[i+1] for i in range(255)) and 0 < vals[255] < 0x2000:
            # plausible token_index; token_table starts at o - vals[255] - ... actually
            # token_table precedes token_index; token_index[i] = offset in token_table.
            # token_table size = vals[255] + len(last token). Try parse tokens.
            tt = o - vals[255]
            # parse 256 tokens from tt
            p = tt
            ok = True
            lens = []
            for i in range(256):
                if p >= len(data): ok = False; break
                l = data[p]
                if l == 0 or l > 16: ok = False; break
                lens.append(l)
                p += 1 + l
            if ok and p == o:
                ti = o
                break
        o += 2
    if ti is None:
        print("token_index not found"); return 1
    token_index = struct.unpack_from("<256H", data, ti)
    tt = ti - token_index[255]
    # parse tokens
    tokens = []
    p = tt
    for i in range(256):
        l = data[p]; tokens.append(data[p+1:p+1+l]); p += 1 + l
    # names blob: search backwards from token_table for num_syms (u64) at 8-align
    ns = None
    for cand in range(tt - 8, max(tt - 0x100000, 0), -8):
        v = u64(data, cand)
        if 0x10000 < v < 0x200000:
            # names blob at cand+8, parse v entries
            q = cand + 8
            okc = True
            for i in range(v):
                if q >= len(data): okc = False; break
                l = data[q]
                if l > 64: okc = False; break
                q += 1 + l
            if okc:
                ns = cand; break
    if ns is None:
        print("num_syms not found"); return 1
    num_syms = u64(data, ns)
    names_off = ns + 8
    # parse names
    syms = []
    q = names_off
    for i in range(num_syms):
        l = data[q]; q += 1
        enc = data[q:q+l]; q += l
        name = b"".join(tokens[b] for b in enc)
        syms.append(name.decode("latin1"))
    # relative base + offsets: kallsyms_offsets precedes num_syms? Layout:
    # kallsyms_offsets (num_syms * s32), kallsyms_relative_base (u64), num_syms (u64), names...
    # Actually order: offsets, relative_base, num_syms, names, markers, token_table, token_index
    rel_base = u64(data, ns - 8 - 8*num_syms - 8) if ns - 8 - 8*num_syms - 8 >= 0 else 0
    offsets_off = ns - 8 - 8*num_syms
    # type chars: one byte per symbol right after names blob
    addr_list = []
    for i in range(num_syms):
        off = struct.unpack_from("<i", data, offsets_off + 4*i)[0]
        addr_list.append(rel_base + off)
    # build sorted list
    pairs = sorted(zip(addr_list, syms))
    import bisect
    addrs_sorted = [a for a, _ in pairs]
    for a in addrs:
        v = int(a, 16)
        i = bisect.bisect_right(addrs_sorted, v) - 1
        if i >= 0:
            print(f"{a} -> 0x{addrs_sorted[i]:016x} {pairs[i][1]}  (+0x{v-addrs_sorted[i]:x})")
        else:
            print(f"{a} -> below first symbol")
    return 0

sys.exit(main())
