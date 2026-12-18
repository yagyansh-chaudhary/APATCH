#!/usr/bin/env bash
# Round 12: the patched image reaches the 32-bit entry and faults at 0xf97bc1
# (decompressor area, since EBP=0x100000 = code32_start). This matches the
# report's experiment (j) "faulted at entry pc=0x100111". So with the header
# fixed, the boot gets PAST gunzip and dies at the 32-bit entry — a DIFFERENT
# bug: likely the decompressed vmlinux ELF is malformed for parse_elf/relocations,
# OR init_size mismatch. EBP=0x100000, EIP=0xf97bc1 is within the ZO (decompressor)
# loaded at ~0xf8xxxx..0x100000. A #GP (v=0d e=001a) at that RIP with IDT=0...
# IDT=00000000 means the decompressor hasn't set up an IDT yet — normal for early
# 32-bit decompressor code? It does set up idt in startup_32... hmm.
#
# KEY: compare with the KNOWN-GOOD path: what does the STOCK image's 32-bit entry
# look like? It boots fine. So the difference is in the decompressed ELF or the
# decompressor's own copy (ZO) — but ZO is part of the payload (compressed), and
# we only changed the vmlinux ELF inside. Wait — the bzImage payload = ZO (decompressor
# vmlinux.bin.gz), which contains the REAL vmlinux ELF compressed inside. Our patch
# modified the inner ELF (the kpimg injection extends PT_LOAD etc.). The outer ZO
# decompresses the inner ELF and runs parse_elf + handle_relocations on it.
# A #GP at 0xf97bc1 during/after decompression suggests handle_relocations crashed
# on the modified ELF phdrs (e.g. p_filesz > p_memsz? we set both equal; or the
# extension pushed filesz beyond the ELF file's actual data?).
#
# Let's check the patched ELF phdr consistency: p_offset+p_filesz <= elf_size?
set -u
python3 -I - "/mnt/c/Users/user/Desktop/apatch/APATCH PORT/porting/build/boottest/rtB-fit.bzImage" <<'PYEOF'
import struct, zlib, sys
rtb = open(sys.argv[1], "rb").read()
ps = 0x42c4
do = zlib.decompressobj(47)
elf = do.decompress(rtb[ps:])
print("elf size", hex(len(elf)))
phoff = struct.unpack("<Q", elf[0x20:0x28])[0]
phnum = struct.unpack("<H", elf[0x38:0x3a])[0]
phent = struct.unpack("<H", elf[0x36:0x38])[0]
for i in range(phnum):
    ph = elf[phoff + i*phent: phoff + (i+1)*phent]
    t, fl = struct.unpack("<II", ph[0:8])
    off, va, pa, fsz, msz, al = struct.unpack("<QQQQQQ", ph[8:56])
    ok = off + fsz <= len(elf)
    print(f"ph{i} type={t} flags={fl} off={off:#x} va={va:#x} pa={pa:#x} filesz={fsz:#x} memsz={msz:#x} align={al:#x} off+fsz<=elfsize? {ok} ({off+fsz:#x} vs {len(elf):#x})")
# also check e_entry and program headers vs section headers overlap
print("e_entry", hex(struct.unpack("<Q", elf[0x18:0x20])[0]))
PYEOF
