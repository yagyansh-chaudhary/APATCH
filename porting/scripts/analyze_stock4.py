#!/usr/bin/env python3
# Figure out init_size = 0x2a4a000 vs ELF delta 0x2a30000 (+0x1a000).
# VO_INIT_SIZE = VO__end - VO__text of decompressed vmlinux. Check ELF shdrs for
# sections beyond PT_LOAD memsz (e.g. .brk, or alignment). Also check e_entry.
import struct, zlib, sys

p = sys.argv[1]
d = open(p, "rb").read()
ps = 0x42c4
do = zlib.decompressobj(47)
out = do.decompress(d[ps:])
print("e_entry:", hex(struct.unpack("<Q", out[0x18:0x20])[0]))
shoff = struct.unpack("<Q", out[0x28:0x30])[0]
shentsize = struct.unpack("<H", out[0x3a:0x3c])[0]
shnum = struct.unpack("<H", out[0x3c:0x3e])[0]
shstrndx = struct.unpack("<H", out[0x3e:0x40])[0]
sh = out[shoff + shstrndx * shentsize: shoff + (shstrndx + 1) * shentsize]
so, ss = struct.unpack("<QQ", sh[24:40])
names = out[so:so + ss]
def nm(off):
    e = names.index(b"\0", off)
    return names[off:e].decode()
rows = []
for i in range(shnum):
    s = out[shoff + i * shentsize: shoff + (i + 1) * shentsize]
    nameoff = struct.unpack("<I", s[0:4])[0]
    typ = struct.unpack("<I", s[4:8])[0]
    flags, addr, off, size = struct.unpack("<QQQQ", s[8:40])
    rows.append((nm(nameoff), typ, flags, addr, off, size))
    if flags & 0x2 and size:
        print(f"ALLOC {rows[-1][0]:22s} addr={addr:#014x} size={size:#x} end={addr+size:#014x}")
# VO__end typically = end of .bss aligned; but init_size delta 0x2a30000 + 0x1a000.
# Maybe the ELF has extra ALLOC beyond segments? compute max alloc end
alloc = [r for r in rows if r[2] & 0x2 and r[5]]
maxend = max(r[3] + r[5] for r in alloc)
text = 0xffffffff81000000
print("max ALLOC end - text:", hex(maxend - text), " init_size:", hex(0x2a4a000))
# print last few alloc sections sorted by addr
for r in sorted(alloc, key=lambda r: r[3])[-8:]:
    print("  ", r[0], hex(r[3]), hex(r[5]))
