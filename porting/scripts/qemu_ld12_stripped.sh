#!/usr/bin/env bash
# Strip fixed blocks from ld12 stream: parse blocks, re-encode fixed blocks as
# dynamic? Too complex. ALTERNATIVE: use libdeflate at level 9 but with a LARGER
# input window trick? No.
#
# Better idea: libdeflate has a C API with libdeflate_deflate_compress and options;
# the gzip CLI only exposes level. But maybe level 9 with --rsyncable-like? No.
#
# PRAGMATIC: what fits slot AND boots? ld9 fits slot for STOCK elf (0xe8f02f) but
# for PATCHED elf ld9=0xe9da6d > slot 0xe978ae by 0x26bf (9903 bytes). SO CLOSE.
# Can we shave 10KB from the patched elf? The blob is 0x3a7b8 (238KB) of which
# most is the kpimg code+preset. Alternatively compress with ld9 but preprocess:
# strip ELF section headers / symbol tables (not needed at boot!)? The kernel
# only uses program headers at boot. We could truncate the ELF's section header
# table (e_shoff=0, e_shnum=0) — saves shnum*64 bytes of FILE but the compressed
# stream shrinks only by the entropy of those bytes (~small, they're mostly
# zeros/offsets). shoff area: file size 0x29ae788; shdrs at end ~0x29axxxx. Maybe
# 100KB of shdr data — compresses to almost nothing. Not enough.
#
# What about removing the .comment etc? Already stripped.
#
# BIGGER IDEA: the kernel decompressor copies phdr filesz bytes; the second
# PT_LOAD (data) has memsz 0xa30000 but filesz 0x6a8000 — the bss is zero-filled
# at runtime, not in file. Fine.
#
# What if we DON'T extend ph0 filesz but instead put the kpimg in the FILE GAP
# between ph0 end (0x20910cc) and ph1 start (0x2200000) = 0x1EF34 bytes of file
# gap, WITHOUT growing filesz — i.e. keep phdr stock, write blob into the gap,
# and rely on... no, parse_elf copies only filesz bytes; the gap wouldn't be
# loaded. The current design grows filesz to include the blob — necessary.
#
# Shave the blob: the trampoline is 8 bytes; blob 0x3a7b8. The blob includes a
# full preset_t at the tail (padded). kpimg-x86 size? check porting/build/kpimg-x86.
set -u
ls -la "/mnt/c/Users/user/Desktop/apatch/APATCH PORT/porting/build/kpimg-x86" 2>/dev/null
BT="/mnt/c/Users/user/Desktop/apatch/APATCH PORT/porting/build/boottest"
python3 -I - "$BT/rtB-fit.bzImage" <<'PYEOF'
import struct, zlib, sys
rtb = open(sys.argv[1], "rb").read()
ps = 0x42c4
do = zlib.decompressobj(47)
elf = do.decompress(rtb[ps:])
# find KP magic: read preset.h for MAGIC_LEN/KP_MAGIC
import re
# search for common magic strings
for m in (b"KPIMG", b"APATCH", b"KPM_", b"kpatch"):
    idx = elf.find(m)
    if idx >= 0:
        print("found", m, "at elf", hex(idx))
# print blob region entropy: first 16 bytes of blob at file 0x20910d0
print("blob head:", elf[0x20910d0:0x20910f0].hex())
print("blob tail:", elf[0x20cb860:0x20cb888].hex())
# how big is the preset_t? scan from blob end backwards for nonzero
i = 0x20cb888 - 1
while i > 0x20910d0 and elf[i] == 0:
    i -= 1
print("last nonzero blob byte at", hex(i), "=> blob nonzero size", hex(i - 0x20910d0 + 1))
PYEOF
