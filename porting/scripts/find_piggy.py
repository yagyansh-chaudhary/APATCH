#!/usr/bin/env python3
"""Locate the embedded piggy (inner compressed vmlinux.bin) inside the
decompressed payload ELF of a bzImage, comparing stock vs rtB-fit."""
import gzip, struct, sys

def payload_elf(path):
    b = open(path, "rb").read()
    off = 0x42c4
    ln = struct.unpack("<I", b[0x24c:0x250])[0]
    return gzip.decompress(b[off:off+ln])

for name, path in (("stock", "/root/qemu2work/wsl2-kernel.bzImage"),
                   ("rtB-fit", "/root/qemu2work/rtB-fit.bzImage")):
    elf = payload_elf(path)
    print("==", name, "elf size", hex(len(elf)))
    # program headers
    phoff = struct.unpack_from("<Q", elf, 0x20)[0]
    phnum = struct.unpack_from("<H", elf, 0x38)[0]
    phentsize = struct.unpack_from("<H", elf, 0x36)[0]
    segs = []
    for i in range(phnum):
        o = phoff + i * phentsize
        p = struct.unpack_from("<IIQQQQQ", elf, o)
        if p[0] == 1:
            segs.append(p)
            print("  LOAD", i, "off", hex(p[2]), "vaddr", hex(p[3]), "filesz", hex(p[5]), "memsz", hex(p[6]))
    # find inner gzip magic (1f 8b 08) occurrences beyond ph0
    offs = []
    i = 0
    while True:
        j = elf.find(b"\x1f\x8b\x08", i)
        if j < 0:
            break
        offs.append(j)
        i = j + 1
    print("  gzip magics at:", [hex(x) for x in offs[:10]], "total", len(offs))
    # piggy usually at end of first LOAD or in a section; check section headers
    shoff = struct.unpack_from("<Q", elf, 0x28)[0]
    shnum = struct.unpack_from("<H", elf, 0x3c)[0]
    shentsize = struct.unpack_from("<H", elf, 0x3a)[0]
    shstrndx = struct.unpack_from("<H", elf, 0x3e)[0]
    if shoff and shnum:
        strtab_off = struct.unpack_from("<Q", elf, shoff + shstrndx * shentsize + 24)[0]
        for i in range(shnum):
            o = shoff + i * shentsize
            nameoff = struct.unpack_from("<I", elf, o)[0]
            end = elf.find(b"\x00", strtab_off + nameoff)
            nm = elf[strtab_off + nameoff:end].decode("latin1")
            if "piggy" in nm or nm in (".rodata", ".data"):
                sh_type, sh_off, sh_size = struct.unpack_from("<IQQ", elf, o + 4)[0], struct.unpack_from("<Q", elf, o + 24)[0], struct.unpack_from("<Q", elf, o + 32)[0]
                print("  section", nm, "off", hex(sh_off), "size", hex(sh_size))
