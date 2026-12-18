#!/usr/bin/env python3
import zlib, struct
b = open("/root/qemu2work/rtB-fit.bzImage", "rb").read()
a = open("/root/qemu2work/wsl2-kernel.bzImage", "rb").read()
ln = struct.unpack("<I", b[0x24c:0x250])[0]
blob = b[0x42c4:0x42c4+ln]
d = zlib.decompressobj(16 + zlib.MAX_WBITS)
out = d.decompress(blob)
print("decompress within payload_len OK:", len(out), "eof", d.eof, "unused", len(d.unused_data))
consumed = ln - len(d.unused_data)
print("stream consumed:", hex(consumed), "payload_len field:", hex(ln))
off = 0x42c4 + consumed
print("rtB-fit bytes after stream end:", b[off:off+32].hex())
print("stock bytes at same payload off:", a[0x42c4+consumed:0x42c4+consumed+32].hex())
# Also: what does the kernel boot decompressor actually use as compressed size?
# arch/x86/boot/compressed/misc.c: decompress_kernel(input_data, input_len, ...) where input_len = payload_length.
# gunzip() in lib/decompress_inflate.c: it reads from input buffer; when inflate returns Z_STREAM_END it stops. Trailing bytes OK.
# BUT the x86 code also checks: if (ret != 0) "uncompression error". inflate can return error if it encounters garbage AFTER stream end? No, it stops at Z_STREAM_END.
# Actually wait: kernel gunzip reads the gzip header, then calls inflate with the remaining input. zlib inflate stops at stream end. So trailing garbage is fine.
# Then why "uncompression error"? Maybe the decompressor used is NOT gzip: the WSL2 kernel may use a different compression (the stock payload starts with 1f 8b = gzip). Both gzip.
# Another possibility: the rtB-fit payload stream, while valid for zlib, uses a deflate feature the kernel's own inflate (older, in lib/inflate.c used by boot decompressor via decompress_unzip? no, boot uses lib/decompress_inflate.c which is full inflate) — should be fine.
# Hmm, actually the x86 boot decompressor might not be the issue — "uncompression error" is printed by arch/x86/boot/compressed/misc.c when decompress_kernel returns error. Could also be "output size exceeds" etc.
# Let me check the ELF that rtB-fit decompresses to: is it a valid kernel ELF the boot code can parse? The boot code parse_elf checks phdrs. Compare phdrs of stock vs rtB-fit ELF:
import gzip
ea = gzip.decompress(a[0x42c4:0x42c4+struct.unpack("<I", a[0x24c:0x250])[0]])
eb = gzip.decompress(blob)
print("elf sizes:", len(ea), len(eb))
for i in range(3):
    off = 64 + i*56
    pa = struct.unpack_from("<IIQQQQQ", ea, off)
    pb = struct.unpack_from("<IIQQQQQ", eb, off)
    print("ph", i, "stock", [hex(x) for x in pa], )
    print("ph", i, "rtB  ", [hex(x) for x in pb])
