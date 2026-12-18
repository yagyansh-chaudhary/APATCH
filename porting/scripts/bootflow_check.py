#!/usr/bin/env python3
"""Simulate the x86 boot decompressor's use of the payload to find why rtB-fit
reports 'uncompression error' while stock boots. The boot stub
(arch/x86/boot/compressed/head_64.S) sets:
    input_data = output + ZO__start?  No -- it uses symbols from the compressed
    kernel: the piggy is appended and input_data/input_len are linker-set.
When qemu -kernel loads a bzImage, the linuxboot rom + 32-bit stub relocate the
*compressed payload* (the gzip stream at payload_offset) — the outer gzip is
decompressed by the 64-bit stub (decompress_kernel) using gunzip with
input_len = payload_length from the setup header? Let's check both hypotheses:
H1: input_len = header payload_length. Stock: stream len == payload_length (match).
    rtB-fit: stream len (0xe29946) < payload_length (0xe978ae). gunzip reads
    header, inflates until Z_STREAM_END — trailing zeros ignored -> should be OK.
    BUT decompress_inflate.c gunzip() does: while (rc == Z_OK) rc = inflate(...);
    if rc != Z_STREAM_END -> error. Trailing garbage after stream end: inflate
    returns Z_STREAM_END exactly at stream end, so OK.
H2: the 64-bit stub uses the size embedded in the compressed ELF (piggy) not the
    header. Then header payload_length is only used by the 32-bit stub to know
    how many bytes to relocate. If payload_length is LARGER than the actual
    compressed payload, the stub relocates extra trailing bytes (zeros) — harmless.

So the outer gzip should decompress fine. The 'uncompression error' likely comes
from the INNER decompression (extract_kernel decompressing the piggy), OR from
a sanity check comparing decompressed size vs expected.

Check: what does the boot code compare? In misc.c, after decompress_kernel, it
calls parse_elf on the output. If parse_elf fails -> "parse_elf error"? different
message. "uncompression error" is printed when decompressor returns non-zero.

gunzip() fails if: bad header, or inflate error, or CRC mismatch. We verified
CRC matches. Inflate of the rtB-fit stream with zlib works. The kernel's own
inflate (lib/inflate.c, used via decompress_inflate) is the same algorithm.

WAIT — maybe the WSL2 kernel is not CONFIG_KERNEL_GZIP but ZSTD! The payload
starts with 1f 8b (gzip) so it is gzip. OK.

Alternative: the x86 boot stub validates the payload_length against the actual
image size: in arch/x86/boot/header.S / main.c, there is a check that
payload_offset + payload_length <= init_size or similar. rtB-fit: payload
0x42c4 + 0xe978ae = 0xe9bb72 <= file size 0xeaa400. Fine.

Hmm, but what about the 64-bit stub's input_len: in head_64.S:
  lea input_data(%rip), ... ; the linker script (compressed/vmlinux.lds) defines
  input_data/input_len from piggy? Actually:
  arch/x86/boot/compressed/vmlinux.lds.S has:
    . = 0; ... piggy.o contains input_data...
  No: misc.c declares `unsigned char input_data[]` etc? In 6.x,
  arch/x86/boot/compressed/head_64.S:
    .data
    input_data: .quad input_data  ...
  The values come from the linker: BOUNDED input_len etc. The piggy is
  appended via misc.c? The compressed kernel build: vmlinux.bin -> mkpiggy ->
  piggy.S with .incbin, linked into vmlinux (compressed). So input_len is the
  COMPILED-IN size of the compressed piggy, not the header field.

So for the OUTER gzip (bzImage payload), the 64-bit stub's gunzip is called with
input_len = compiled-in piggy size of the *outer* compressed kernel?? No wait.
I'm confusing levels. Let me get it right:

bzImage = setup sectors + [compressed kernel image] + trailer.
The "compressed kernel image" = arch/x86/boot/compressed/vmlinux (an ELF), which
itself is the gzip/whatever of (head.o+misc.o+...+piggy.o). The piggy.o contains
vmlinux.bin compressed AGAIN (inner). So:
  Level 0: bzImage payload (gzip) -> decompresses to compressed/vmlinux ELF (43MB).
    This is done by the 32/64-bit boot stub using gunzip with input at
    payload_offset and input_len = payload_length? OR compiled-in?
  Level 1: compressed/vmlinux ELF runs, extract_kernel() decompresses the piggy
    (inner gzip) using compiled-in input_data/input_len -> vmlinux.bin (real
    kernel) -> jumps to it.

For level 0: arch/x86/boot/compressed/head_32.S / head_64.S: the stub receives
the compressed image location from the 32-bit entry which gets it from the boot
protocol: the protected-mode code is at code32_start; the payload follows the
setup; its size is in the header (payload_length). head_64.S sets:
   movl $input_len, %eax ... no.
In 6.x head_64.S:
   /* Set up the boot page tables... */
   leaq (rva)(input_data)(%rbx) ...
Hmm, actually misc.c's decompress_kernel gets called from head_64.S with
arguments: rsi = input_data pointer, rdx = input_len? Let me recall:
head_64.S:
   movq %rsi, %rdx  # input_len?
Not sure. But the KEY: when qemu loads via -kernel, the linuxboot rom loads the
whole bzImage, runs setup, which jumps to the 32-bit protected mode entry at
code32_start. The 32-bit stub (head_32.S) computes the address of the compressed
payload as: protected_mode_start + (setup_sects+1)*512 + payload_offset? It uses
the header fields. And the LENGTH: it uses payload_length? In arch/x86/boot/
compressed/head_32.S:
   leal (BP_payload_offset)(%esi), %ebx ...
I believe the 64-bit stub's input_len comes from the header's payload_length via
the 32-bit stub passing it. If rtB-fit's payload_length (0xe978ae) is bigger than
the actual stream (0xe29946), gunzip still stops at stream end — UNLESS the
kernel's gunzip implementation requires consuming exactly input_len? No.

OK, empirics beat theory: test level-0 decompression with input_len = payload_length
vs actual. Already did: zlib decompress within payload_len works (eof True, unused 450408). So level 0 is fine with zlib.

Then why "uncompression error"? That message is printed by misc.c's error()
routine: `error("uncompression error")` happens when decompress_kernel() returns
non-zero, which happens when the level-0 gunzip fails. But zlib says it's fine...
UNLESS the boot decompressor for THIS kernel is not gunzip but the payload is
decompressed by a different method selected by magic. 1f 8b = gzip -> gunzip.

Hmm wait — maybe the issue is that qemu's linuxboot rom loads the bzImage and the
32-bit stub RELOCATES the payload to a safe address using init_size as the
destination size. init_size = 0x2a4a000 (stock value kept). The stub copies
payload_length bytes from payload_offset to the relocation target. For rtB-fit,
payload_length is stock 0xe978ae but the actual new stream is only 0xe29946, so
it copies 0xe978ae bytes: the new stream + zeros (we saw zeros after stream end).
Then gunzip on that buffer: header OK, inflate stops at stream end, CRC read
from right after stream end — which are the zeros... wait no: the CRC/ISIZE
are part of the gzip stream, located at stream end (0xe29946..+8), BEFORE the
zeros. zlib consumed 0xe29946 including CRC. So CRC is read correctly. Fine.

So level-0 should work. Let me test the EXACT scenario: decompress buffer of
payload_length bytes where stream ends early — done, works.

Maybe the problem is different: "uncompression error" in qemu2_e was printed —
but maybe it comes from the INNER decompressor (level 1), whose error message is
the same string ("uncompression error" is in misc.c error strings used for both
levels? Level 1 extract_kernel also calls decompress_kernel -> same message).
Level 1 decompresses the piggy inside the compressed ELF. The piggy location is
compiled into the compressed kernel via symbols piggy_start/piggy_end (or
input_data/input_len). make_rtB.py extended ph0 filesz and wrote payload at
text_end — if the piggy symbols point into the region now occupied by kpimg,
the inner decompression reads kpimg bytes as gzip -> "uncompression error"!
Where is the piggy in the compressed ELF? The two gzip magics: 0xb74ece (in
.text range 0x200000..0x13f6168? 0xb74ece = 12MB, yes inside .text file range
but .text ends at 0x200000+0x11f6168=0x13f6168, so 0xb74ece is inside .text) and
0x141e4a8 (inside .rodata). The piggy is usually at the very end of the
compressed kernel's file, often in .rodata or a trailing section. 0x141e4a8 in
.rodata — but the failed decompression said "invalid distance too far back" —
so maybe not at the magic. The piggy might not start exactly at 1f 8b if it has
a custom header? For gzip it must. Hmm, "unknown header flags set" at 0xb74ece
means byte at +3 is not 0/8/... So 0xb74ece is not a real gzip start (coincidence).
For 0x141e4a8: header flags? let me check bytes. Actually both failed, so
neither is a clean piggy start, OR the piggy is compressed with a method whose
magic isn't 1f8b (zstd: 28 b5 2f fd; xz: fd 37 7a 58 5a). Search for those.
"""
import struct, gzip

def payload_elf(path):
    b = open(path, "rb").read()
    off = 0x42c4
    ln = struct.unpack("<I", b[0x24c:0x250])[0]
    return gzip.decompress(b[off:off+ln])

ea = payload_elf("/root/qemu2work/wsl2-kernel.bzImage")
for magic, nm in ((b"\x28\xb5\x2f\xfd", "zstd"), (b"\xfd7zXZ\x00", "xz"), (b"\x04\x22\x4d\x18", "lz4"), (b"\x02!L\x18", "lz4-legacy"), (b"\x89LZO", "lzo"), (b"BZh", "bzip2"), (b"\x1f\x8b", "gzip")):
    offs = []
    i = 0
    while True:
        j = ea.find(magic, i)
        if j < 0:
            break
        offs.append(j)
        i = j + 1
    if offs:
        print(nm, "magics at", [hex(x) for x in offs[:10]], "count", len(offs))
# The piggy in compressed kernel is at the END of the file usually (after all
# sections, in the file gap or appended). Check end of file:
print("last 64 bytes of stock payload ELF:", ea[-64:].hex())
print("file size", hex(len(ea)))
