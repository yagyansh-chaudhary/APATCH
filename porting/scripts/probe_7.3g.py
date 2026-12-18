#!/usr/bin/env python3 -I
import struct
base = "/mnt/c/Users/user/Desktop/apatch/APATCH PORT/porting/build/boottest/"
data = open(base + "vmlinux-zstd.elf", "rb").read()
FLAT = 0x200000
def flat(foff): return foff - FLAT
def foff(f): return f + FLAT
def u32(f): return struct.unpack_from("<i", data, foff(f))[0]
def u64(f): return struct.unpack_from("<Q", data, foff(f))[0]

mk_flat = 0x01dbede4
mk = foff(mk_flat); mcount = 0x40a
markers = [struct.unpack_from("<I", data, mk + 4*k)[0] for k in range(mcount)]
# markers[i] = offset into names of symbol index i*256. So names_start = mk_flat - markers[-1] is wrong;
# markers[-1] is offset of last 256-block, names_end = mk_flat. names_start = mk_flat - ??? 
# Actually markers give offsets from names start. names_start unknown; but names_end = mk_flat.
# kptools found names start 0x1a0147c by verify_names_candidate using markers: pos - cand == mark_len.
# markers[1] should equal offset of symbol 256 from names start.
print("markers[1..5]", [hex(m) for m in markers[1:6]])
# So names_start = (position of symbol 256) - markers[1]. If kptools names start is right,
# symbol 256 is at names_start + markers[1]. Verify by decoding at that pos and checking the walk.
names_flat = 0x1a0147c
tt = foff(0x01dbfe08)
tokens = []
tp = tt
for k in range(256):
    e = data.index(b"\x00", tp); tokens.append(data[tp:e].decode("latin1")); tp = e + 1
def decomp(p):
    ln = data[p]; p += 1
    if ln > 0x7F: ln = (ln & 0x7F) | (data[p] << 7); p += 1
    out = ""
    for k in range(ln):
        t = tokens[data[p+k]]; out += t[0] if (k==0 and t) else t
    return out, p+ln
# decode symbol 256 from names_flat
p = foff(names_flat)
for i in range(257):
    s, p = decomp(p)
print("sym[256] =", repr(s), "pos flat", hex(flat(p)), "expected", hex(names_flat + markers[1]))
# So names_flat is consistent. Then banner_idx 177454 in this walk. entry should be at offsets_start + 177454*4.
# But no s32 == banner flat anywhere. Maybe offsets are NOT relative to flat base: relative_base may be
# 0xffffffff81000000 but the "offset" for a VA is VA - relative_base, and flat = phys - 0x1000000.
# VA = 0xffffffff81000000 + (phys - 0x1000000) only if vaddr-paddr delta is constant 0xffffffff80000000.
# Check ELF phdrs for deltas.
import sys
eh = data[:64]
phoff = struct.unpack_from("<Q", data, 32)[0]
phnum = struct.unpack_from("<H", data, 56)[0]
phentsize = struct.unpack_from("<H", data, 54)[0]
for i in range(phnum):
    ph = data[phoff+i*phentsize: phoff+(i+1)*phentsize]
    p_type, p_flags, p_offset, p_vaddr, p_paddr, p_filesz, p_memsz, p_align = struct.unpack("<IIQQQQQQ", ph)
    if p_type == 1:
        print("PT_LOAD off=%#x vaddr=%#x paddr=%#x filesz=%#x memsz=%#x flags=%d delta=%#x" % (p_offset, p_vaddr, p_paddr, p_filesz, p_memsz, p_flags, (p_vaddr - p_paddr) & (2**64-1)))
