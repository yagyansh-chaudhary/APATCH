#!/usr/bin/env python3
# Forensics on the stock bzImage tail [0xe9bb72, 0xeaa400): what is it?
# build.c writes: setup (0x4000) + kernel (sys_size*16 - 4 bytes incl payload) + CRC32.
# syssize = 0xea640 -> sys_size*16 = 0xea6400. setup+that = 0x4000 + 0xea6400 = 0xeaa400 = file size.
# So payload region is [0x42c4, 0x42c4 + 0xe978ae) = [0x42c4, 0xe9bb72). Then build.c pads
# from 0xe9bb72 to (0xeaa400 - 4) with ZEROS and writes CRC at the last 4 bytes.
# But we saw NON-ZERO bytes at 0xe9bb72+0xe... So this kernel was NOT built by
# plain build.c: the tail is something else — maybe the WSL2 kernel appends an
# EFI stub image or a "config" blob. Let's inspect: strings, and check if it
# looks like a PE (MZ) or ELF or another bzImage.
import struct, sys
p = sys.argv[1]
d = open(p, "rb").read()
tail = d[0xe9bb72:]
print("tail len", hex(len(tail)))
print("first 64:", tail[:64].hex())
print("MZ?", tail[:2] == b"MZ", "ELF?", tail[:4] == b"\x7fELF", "gzip?", tail[:2] == b"\x1f\x8b")
# search for magic within tail
for magic, name in ((b"MZ", "MZ"), (b"\x7fELF", "ELF"), (b"\x1f\x8b", "gzip"), (b"PE\0\0", "PE"), (b"HdrS", "HdrS"), (b"BA", "BA?")):
    idx = tail.find(magic)
    if idx >= 0:
        print(f"{name} at tail+{idx:#x} (file {0xe9bb72+idx:#x})")
# entropy / zero runs
runs = []
cur = tail[0] == 0; start = 0
for i, b in enumerate(tail):
    z = b == 0
    if z != cur:
        runs.append((start, i, cur))
        cur = z; start = i
runs.append((start, len(tail), cur))
print("zero/nonzero runs (first 20):", [(hex(a), hex(b), z) for a, b, z in runs[:20]])
# strings
import re
strs = re.findall(rb"[\x20-\x7e]{6,}", tail)
print("strings:", [s.decode() for s in strs[:20]])
