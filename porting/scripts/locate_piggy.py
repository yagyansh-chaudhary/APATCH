#!/usr/bin/env python3
"""Locate the inner piggy (compressed vmlinux.bin) inside the compressed-kernel
payload ELF. The boot decompressor (extract_kernel in misc.c) finds the piggy via
the symbols input_data/input_len or piggy_start/piggy_end which are absolute
addresses stored in the .data of the compressed kernel. Since we have no symtab,
we use the linker map convention: piggy is appended at the end of the compressed
kernel image, and .data of the compressed kernel holds input_data/input_len.
The compressed kernel's .data is at file 0x2200000 (LOAD1). Search its .data for
u64 values that look like vaddr in range and a following u64 size, then check
that file offset for a known compression magic."""
import struct, gzip

def payload_elf(path):
    b = open(path, "rb").read()
    off = 0x42c4
    ln = struct.unpack("<I", b[0x24c:0x250])[0]
    return gzip.decompress(b[off:off+ln])

ea = payload_elf("/root/qemu2work/wsl2-kernel.bzImage")
# LOAD1: file 0x2200000, vaddr 0xffffffff83000000, filesz 0x6a8000
data_off, data_va, data_sz = 0x2200000, 0xffffffff83000000, 0x6a8000
# scan .data for (u64 ptr in LOAD0/1 vaddr range, u64 len plausible)
magics = {b"\x1f\x8b": "gzip", b"\x28\xb5\x2f\xfd": "zstd", b"\xfd7zXZ\x00": "xz"}
for o in range(data_off, data_off + data_sz - 16, 8):
    ptr, ln = struct.unpack_from("<QQ", ea, o)
    if 0xffffffff81000000 <= ptr < 0xffffffff84000000 and 0x1000000 < ln < 0x4000000:
        # convert vaddr to file offset: LOAD0 vaddr 0xffffffff81000000 -> file 0x200000
        if ptr < 0xffffffff83000000:
            fo = 0x200000 + (ptr - 0xffffffff81000000)
        else:
            fo = 0x2200000 + (ptr - 0xffffffff83000000)
        m = None
        for mg, nm in magics.items():
            if ea[fo:fo+len(mg)] == mg:
                m = nm
                break
        print("input_data? at .data+", hex(o - data_off), "ptr", hex(ptr), "len", hex(ln), "file off", hex(fo), "magic", m)
