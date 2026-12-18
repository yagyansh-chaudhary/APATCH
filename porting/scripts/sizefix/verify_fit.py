#!/usr/bin/env python3 -I
# Static verification of a candidate image vs stock. Path args only.
import struct, sys, zlib

def load(path):
    bz = open(path, "rb").read()
    setup = bz[0x1f1] or 4
    ps = (setup + 1) * 512
    poff = struct.unpack_from("<H", bz, 0x248)[0]
    plen = struct.unpack_from("<I", bz, 0x24c)[0]
    start = ps + poff
    d = zlib.decompressobj(16 + zlib.MAX_WBITS)
    elf = d.decompress(bz[start:start+plen]) + d.flush()
    return bz, start, plen, elf, len(d.unused_data)

def flat_of(elf):
    phoff = struct.unpack_from("<Q", elf, 0x20)[0]
    phentsize = struct.unpack_from("<H", elf, 0x36)[0]
    phnum = struct.unpack_from("<H", elf, 0x38)[0]
    segs = []
    for i in range(phnum):
        o = phoff + i*phentsize
        p_type = struct.unpack_from("<I", elf, o)[0]
        p_offset, p_vaddr, p_paddr, p_filesz, p_memsz = struct.unpack_from("<QQQQQ", elf, o+8)
        if p_type == 1:
            segs.append((p_offset, p_vaddr, p_paddr, p_filesz, p_memsz))
    phys_base = min(s[2] for s in segs)
    flat_size = max(s[2]+s[4] for s in segs) - phys_base
    flat = bytearray(flat_size)
    for p_offset, p_vaddr, p_paddr, p_filesz, p_memsz in segs:
        fo = p_paddr - phys_base
        flat[fo:fo+p_filesz] = elf[p_offset:p_offset+p_filesz]
    return flat, phys_base

stock_path, cand_path = sys.argv[1:3]
sbz, sstart, slen, self_, sunused = load(stock_path)
cbz, cstart, clen, celf, cunused = load(cand_path)
print("stock file=%#x payload_len=%#x init_size=%#x" % (len(sbz), slen, struct.unpack_from("<I", sbz, 0x260)[0]))
print("cand  file=%#x payload_len=%#x init_size=%#x" % (len(cbz), clen, struct.unpack_from("<I", cbz, 0x260)[0]))
print("file size identical:", len(sbz) == len(cbz))
print("payload_length identical:", slen == clen)
print("init_size identical:", struct.unpack_from("<I", sbz, 0x260)[0] == struct.unpack_from("<I", cbz, 0x260)[0])
print("syssize identical:", struct.unpack_from("<I", sbz, 0x1f4)[0] == struct.unpack_from("<I", cbz, 0x1f4)[0])
# header bytes 0..0x1000 diff
hdr_diff = [o for o in range(0, 0x1000) if sbz[o] != cbz[o]]
print("header[0..0x1000] diff offsets:", [hex(o) for o in hdr_diff])
# tail diff (after payload end)
send = sstart + slen
cend = cstart + clen
tail_diff = []
lo = min(send, cend, len(sbz), len(cbz))
for o in range(lo, min(len(sbz), len(cbz))):
    if sbz[o] != cbz[o]:
        tail_diff.append(o)
        if len(tail_diff) > 8: break
print("tail diff count(>8 capped):", len(tail_diff), "first:", [hex(o) for o in tail_diff[:8]])
# payload region diff count
pd = sum(1 for o in range(min(send,cend), min(len(sbz),len(cbz))) if False)
# ELF/flat diff
sflat, sbase = flat_of(self_)
cflat, cbase = flat_of(celf)
print("elf sizes: stock %#x cand %#x" % (len(self_), len(celf)))
diffs = [o for o in range(min(len(sflat), len(cflat))) if sflat[o] != cflat[o]]
# group
groups = []
for o in diffs:
    if groups and o - groups[-1][1] <= 16:
        groups[-1][1] = o
    else:
        groups.append([o, o])
print("flat diff groups: %d" % len(groups))
for g in groups[:20]:
    print("  flat [0x%x .. 0x%x]  len %d" % (g[0], g[1], g[1]-g[0]+1))
# hook check: start_kernel flat offset 0x22afb00 per v3 report; hook at +4
sk = 0x22afb00
print("cand hook bytes @sk+4: %s (expect e8 + rel32)" % cflat[sk+4:sk+9].hex())
rel = struct.unpack_from("<i", cflat, sk+5)[0]
target = (sk + 9 + rel) & 0xffffffff
print("cand call target flat: %#x" % target)
print("cand bytes at target (trampoline): %s" % cflat[target:target+8].hex())
rel2 = struct.unpack_from("<i", cflat, target+2)[0]
print("trampoline call target flat: %#x" % ((target + 6 + rel2) & 0xffffffff))
# KP1158 magic in cand flat
i = cflat.find(b"KP1158")
print("KP1158 in cand flat at %#x" % i)
# payload decompresses cleanly and ISIZE matches?
d = zlib.decompressobj(16 + zlib.MAX_WBITS)
elf2 = d.decompress(cbz[cstart:cstart+clen]) + d.flush()
print("cand payload re-decompress elf=%#x unused=%#x (slot padding)" % (len(elf2), len(d.unused_data)))
