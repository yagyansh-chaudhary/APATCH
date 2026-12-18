#!/usr/bin/env python3
# Deeper: find where 0x1a000 comes from; check ZO layout (decompressor) size; tail nonzero bytes.
import struct, zlib, sys

p = sys.argv[1]
d = open(p, "rb").read()
ps = 0x42c4
pl = 0xe978ae
do = zlib.decompressobj(47)
out = do.decompress(d[ps:])
tail = do.unused_data
nz = [(i, b) for i, b in enumerate(tail) if b != 0]
print("tail len", hex(len(tail)), "nonzero count", len(nz), "first nonzero:", [(hex(i), hex(b)) for i, b in nz[:10]])
print("last 8 bytes of file:", d[-8:].hex(), "crc-style?", hex(struct.unpack("<I", d[-4:])[0]))

# ELF section headers to find .bss etc.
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
maxend = 0
for i in range(shnum):
    s = out[shoff + i * shentsize: shoff + (i + 1) * shentsize]
    nameoff, typ, flags, addr, off, size = struct.unpack("<IIQQQQ", s[0:32])
    if flags & 0x2 and size:
        end = addr + size
        if end > maxend:
            maxend = end
        print(f"ALLOC {nm(nameoff):20s} addr={addr:#x} size={size:#x} end={end:#x}")
print("max ALLOC end (virt):", hex(maxend), " - _text(0xffffffff81000000) =", hex(maxend - 0xffffffff81000000))
print("init_size 0x2a4a000; diff =", hex(0x2a4a000 - (maxend - 0xffffffff81000000)))
# maybe VO__end includes .brk? check sections after bss
