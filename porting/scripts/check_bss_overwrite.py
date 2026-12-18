#!/usr/bin/env python3
"""Check whether the rtB-fit payload overwrote .bss-covered file data.
The flat image built by make_rtB.py spans phys_base..max(p_paddr+p_memsz).
Writing payload at text_end (flat) then syncing back into ELF segments copies
flat bytes into elf file ranges per segment. If a segment's file range overlaps
the payload area, real data got clobbered. Report which ELF file ranges the
payload/trampoline occupy and what was there in stock."""
import gzip, struct

def payload_elf(path):
    b = open(path, "rb").read()
    off = 0x42c4
    ln = struct.unpack("<I", b[0x24c:0x250])[0]
    return gzip.decompress(b[off:off+ln])

ea = payload_elf("/root/qemu2work/wsl2-kernel.bzImage")
eb = payload_elf("/root/qemu2work/rtB-fit.bzImage")

# rtB-fit ph0: filesz 0x1ecb888, file 0x200000..0x20cb888
# stock ph0: filesz 0x1e910cc, file 0x200000..0x20e910cc
# The payload was written at flat text_end = phys_base + 0x1e910cc? text_end = xseg paddr - phys_base + filesz.
# phys_base = 0x1000000. xseg paddr = 0x1000000. So text_end flat = 0x1e910cc. payload_flat = align16(0x1e910cc) = 0x1e910d0.
# In ELF file coords: 0x200000 + 0x1e910d0 = 0x20910d0. That matches first big diff range start 0x20910d0!
print("payload written at ELF file", hex(0x20910d0), "..", hex(0x20910d0 + 239400))
print("trampoline at approx", hex(0x20910d0 + 239400 + 15 & ~15))
# So the payload sits in file range 0x20910d0.. which is BEYOND stock ph0 filesz (0x20910cc) but INSIDE rtB ph0 filesz (0x20cb888).
# The question: in the STOCK elf, what is at file 0x20910cc..0x20cb888? It is the file gap between ph0 end and ph1 start (0x2200000). In stock it contains... let us check: is it zeros or piggy?
gap = ea[0x20910cc:0x2200000]
print("stock gap size", hex(len(gap)), "all zero:", all(x == 0 for x in gap))
# and in rtB-fit, the ph0 was extended to cover the payload; ph1 unchanged at 0x2200000.
# Now: the boot decompressor loads ph0 (filesz) to vaddr, then ph1. The piggy: where is it? gzip magics at 0xb74ece and 0x141e4a8 — both BEFORE 0x20910d0, so piggy is inside original ph0, safe.
# So the payload did NOT clobber the piggy. Then why "uncompression error"?
# Hmm wait — maybe the inner decompressor (extract_kernel in misc.c) locates the piggy via symbols piggy_start/piggy_end compiled into the compressed kernel — those are addresses in the compressed ELF's .rodata, unaffected.
# Let me reconsider: "uncompression error" printed by misc.c error() when decompress returns non-zero. The decompress of the INNER piggy uses gunzip too. The piggy is at file 0xb74ece or 0x141e4a8? Which one? piggy is usually appended at the end of .rodata or in its own section. Both gzip magics are before 0x20910d0 so unchanged... but wait, diff ranges show changes at 0x60-0x6a (ELF header e_entry/e_phoff?) — 0x60 is e_entry? ELF64 header: e_entry at 0x18. 0x60 is within ph0 (starts 0x40): ph0 p_filesz/p_memsz at 0x40+32=0x60. Yes that is the extended filesz. OK.
# Other diffs: 0x20aebf0.., 0x20afad0.., 0x20c8670.., 0x20cb3d8.., 0x20cb880.. — all within the new payload area (>0x20910d0). And 0x24afb05-0x24afb08 — inside ph1 (.init.text region file 0x24af000..). That is the start_kernel hook (sk+4) patch! sk static =? file 0x24afb05 -> in .init.text? start_kernel is in .init.text. Yes.
# So the payload ELF is fine structurally. Then the inner decompressor fails on the piggy? But piggy unchanged...
# UNLESS the piggy is located AFTER the original text end in the flat memory image — i.e., in the region that now contains the kpimg payload. The piggy in the COMPRESSED kernel is embedded as piggy.o at link time, typically at the end of .rodata or in .data. gzip magic at 0x141e4a8 is inside .rodata (0x1400000..0x1a85ca6). 0xb74ece is inside .text (0x200000..0x13f6168)? 0xb74ece < 0x13f6168 yes — that could be a coincidental gzip magic in code, or the actual piggy if .text extended... The real piggy is usually at the END of the file or in a dedicated section. Let me check section headers for .piggy or similar... earlier find_piggy printed only .rodata/.data because of the name filter. Let me list ALL sections with offsets > 0x20910cc.
print("sections with off > 0x20910cc:")
shoff = struct.unpack_from("<Q", ea, 0x28)[0]
shnum = struct.unpack_from("<H", ea, 0x3c)[0]
shentsize = struct.unpack_from("<H", ea, 0x3a)[0]
shstrndx = struct.unpack_from("<H", ea, 0x3e)[0]
strtab_off = struct.unpack_from("<Q", ea, shoff + shstrndx * shentsize + 24)[0]
for i in range(shnum):
    o = shoff + i * shentsize
    nameoff = struct.unpack_from("<I", ea, o)[0]
    end = ea.find(b"\x00", strtab_off + nameoff)
    nm = ea[strtab_off + nameoff:end].decode("latin1")
    sh_off = struct.unpack_from("<Q", ea, o + 24)[0]
    sh_size = struct.unpack_from("<Q", ea, o + 32)[0]
    if sh_off > 0x20910cc and sh_size > 0:
        print(" ", nm, "off", hex(sh_off), "size", hex(sh_size))
