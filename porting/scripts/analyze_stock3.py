#!/usr/bin/env python3
# Stock bzImage deep dive: tail contents, ZO (decompressor) region, init_size formula.
import struct, zlib, sys

p = sys.argv[1]
d = open(p, "rb").read()
ps = 0x42c4
pl = 0xe978ae
init_size = struct.unpack("<I", d[0x260:0x264])[0]
do = zlib.decompressobj(47)
out = do.decompress(d[ps:])
tail = do.unused_data
print("tail len", hex(len(tail)), "tail start file off", hex(ps + pl))
# The tail is NOT all zero: it contains what looks like code (0x31 0xc0 = xor eax,eax...).
# This is the x86 boot setup tail? No — payload is at 0x42c4; tail after payload is
# probably the EFI PE/COFF or the "setup_data"? Let's look: maybe it's a second copy
# or the efi stub. Print a hexdump of first 64 bytes and check for MZ/PE.
print("tail[0:64]:", tail[:64].hex())
print("MZ at tail?", tail[:2] == b"MZ")
# search for PE header
idx = tail.find(b"PE\0\0")
print("PE sig at tail off", hex(idx) if idx >= 0 else None)
# search whole file for PE
idx2 = d.find(b"PE\0\0")
print("PE sig in whole file at", hex(idx2) if idx2 >= 0 else None)
# The tail might be the EFI handover / PE COFF appended by efi stub? Actually WSL kernel
# has an EFI stub; the bzImage may carry the PE at the end? Let's check setup header
# pecoff: offset 0x264? no: at 0x264? Actually 'handover_offset' 0x264, 'kernel_info_offset' 0x268.
# PE/COFF header offset is stored at setup+0x264? No: in boot protocol, the PE offset is
# at handover_offset? The EFI stub PE header offset is at offset 0x3c of the MZ...
# Simpler: WSL2 bzImage built with CONFIG_EFI_STUB: the PE header is embedded at the
# start of setup (the MZ header at offset 0 of setup). Check d[0:2].
print("file[0:2]:", d[0:2].hex(), "pe_off field @0x3c:", hex(struct.unpack("<I", d[0x3c:0x40])[0]))
pe = struct.unpack("<I", d[0x3c:0x40])[0]
print("PE sig at", hex(pe), d[pe:pe+4])
