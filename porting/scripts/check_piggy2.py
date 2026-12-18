#!/usr/bin/env python3
"""Find the inner piggy properly: in arch/x86/boot/compressed, piggy is in
section .rodata..compressed? Actually mkpiggy embeds it as piggy_start..piggy_end
in the compressed kernel's data. The compressed kernel ELF (payload) contains
the piggy in its .rodata (gzip stream). The gzip magic at 0x141e4a8 is inside
.rodata (0x1400000..0x1a85ca6) - that is likely the piggy. Check it decompresses
and its size, in both stock and rtB-fit payloads. Also check whether the boot
decompressor's input_len (payload_length field) being LARGER than the actual
stream causes gunzip to fail: kernel gunzip() in lib/decompress_inflate.c reads
the whole input_len? It processes until stream end; but the x86 boot wrapper
(misc.c) may pass output_len and check. Actually there is a known check in
decompress_inflate.c gunzip(): after inflate returns Z_STREAM_END it reads
CRC32/ISIZE from the input and compares. If input_len includes trailing zeros,
the CRC read position is still right after stream end — fine.

BUT the real x86 boot path for -kernel: the setup code (arch/x86/boot/header.S
and main.c) calls extract_kernel() in the 32-bit stub, which relocates the
compressed payload and calls decompress_kernel with input_len = ... from the
boot header? Let me check what input_len the decompressor uses: in
arch/x86/boot/compressed/misc.c: `unsigned long input_len` is a global set by
head_64.S from... actually the piggy size is compiled in. When qemu -kernel loads
bzImage, the linuxboot option rom loads it and jumps to the 32-bit entry; the
32-bit stub (arch/x86/boot/compressed/head_32.S) computes the compressed kernel
location from the setup header fields payload_offset/payload_length? No - the
compressed kernel is appended after setup at a known offset; the stub uses
`bp->hdr.payload_offset` etc? In arch/x86/boot/compressed/head_32.S:
   lea (BP_init_size)... it uses init_size from header to find the payload end.
The input_data/input_len globals in misc.c are set in head_64.S:
   input_len = *(unsigned long *)(output + ...)?
Actually in head_64.S: `.data` section has input_data, input_len, output_data... set by the linker from piggy symbols? No.

Simplest empirical check: decompress the INNER piggy from both payloads and compare sizes; if rtB-fit inner piggy is intact, then "uncompression error" is about the OUTER stream handling.
"""
import gzip, struct, zlib

def payload_elf(path):
    b = open(path, "rb").read()
    off = 0x42c4
    ln = struct.unpack("<I", b[0x24c:0x250])[0]
    return gzip.decompress(b[off:off+ln])

for name, path in (("stock", "/root/qemu2work/wsl2-kernel.bzImage"),
                   ("rtB-fit", "/root/qemu2work/rtB-fit.bzImage")):
    elf = payload_elf(path)
    print("==", name)
    for off in (0xb74ece, 0x141e4a8):
        blob = elf[off:]
        d = zlib.decompressobj(16 + zlib.MAX_WBITS)
        try:
            out = d.decompress(blob, 1)
            # decompress fully in chunks to avoid memory blow
            full = d.decompress(blob)
            full += d.flush()
            print("  piggy candidate at", hex(off), "decompressed", hex(len(full)), "consumed", hex(len(blob) - len(d.unused_data)))
        except Exception as e:
            print("  candidate at", hex(off), "ERROR:", e)
