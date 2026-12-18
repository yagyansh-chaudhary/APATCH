#!/usr/bin/env python3 -I
# Probe kallsyms layout in the flat (decompressed) WSL2 kernel image.
import struct, sys, ctypes

BASE = "/mnt/c/Users/user/Desktop/apatch/APATCH PORT/porting/build/boottest/"
flat = open(BASE + "vmlinux-zstd.elf", "rb").read()
print("flat size = 0x%x" % len(flat))

NAMES = 0x01a0147c
MARKERS = 0x01dbede4
TOK = 0x01dbfe08

def read_tokens():
    toks = []
    pos = TOK
    for i in range(512):
        end = flat.index(b"\x00", pos)
        toks.append(flat[pos:end].decode("latin1"))
        pos = end + 1
    return toks, pos

toks, tok_end = read_tokens()
print("token table ends at 0x%x (token_index expected 0x01dc01c0)" % tok_end)

def decomp(pos):
    length = flat[pos]; pos += 1
    if length > 0x7f:
        length = (length & 0x7f) + (flat[pos] << 7); pos += 1
    out = []
    for _ in range(length):
        out.append(toks[flat[pos]]); pos += 1
    return "".join(out), pos

pos = NAMES
num = 0
banner_idx = -1
start_kernel_idx = -1
first_syms = []
while pos < MARKERS:
    sym, pos2 = decomp(pos)
    if len(first_syms) < 5: first_syms.append(sym)
    if sym == "linux_banner" and banner_idx < 0: banner_idx = num
    if sym == "start_kernel" and start_kernel_idx < 0: start_kernel_idx = num
    pos = pos2
    num += 1
print("first syms:", first_syms)
print("walked names: num=%d pos_end=0x%x markers=0x%x banner_idx=%d start_kernel_idx=%d" %
      (num, pos, MARKERS, banner_idx, start_kernel_idx))

markers_end = 0x01dbfe10
num_syms_field = struct.unpack("<I", flat[NAMES-4:NAMES])[0]
rel_base = struct.unpack("<Q", flat[NAMES-12:NAMES-4])[0]
print("num_syms field @names-4 = 0x%x ; walked=%d ; relative_base @names-12 = 0x%016x" % (num_syms_field, num, rel_base))
offsets_end = NAMES - 12
offsets_start = offsets_end - num * 4
print("derived offsets range: [0x%08x, 0x%08x)" % (offsets_start, offsets_end))
b = flat.find(b"Linux version 7.3.0-10-generic")
print("linux_banner flat offset: 0x%x" % b)
if banner_idx >= 0:
    e = struct.unpack("<i", flat[offsets_start + banner_idx*4 : offsets_start + banner_idx*4 + 4])[0]
    print("banner offsets entry = 0x%08x" % (e & 0xffffffff))
if start_kernel_idx >= 0:
    sk_off = struct.unpack("<i", flat[offsets_start + start_kernel_idx*4 : offsets_start + start_kernel_idx*4 + 4])[0] & 0xffffffff
    print("start_kernel offsets entry = 0x%08x" % sk_off)
    print("start_kernel first 24 bytes:", flat[sk_off:sk_off+24].hex())
