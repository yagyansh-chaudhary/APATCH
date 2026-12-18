#!/usr/bin/env python3
# Why would libdeflate-gzip -12 output fail the kernel inflate while gzip -9 works?
# Hypothesis: libdeflate emits dynamic-Huffman blocks with a feature the kernel's
# old inflate mishandles? Unlikely. More likely: the kernel reads input_len =
# payload_length bytes (stock 0xe978ae) and the rtB stream is SHORTER, so after
# Z_STREAM_END... no, it stops at stream end.
#
# Wait — actually re-read __gunzip: it loops `while (rc == Z_OK)`. zlib_inflate
# returns Z_STREAM_END at end -> rc=0 break. Fine.
#
# BUT: the kernel inflate (lib/zlib_inflate/inflate.c) is the OLD zlib 1.2.1-ish
# implementation. One known difference: kernel inflate does NOT support
# "inflatePrime" etc. Not relevant.
#
# Let's diff the two streams' block structure: parse deflate block headers.
import struct, zlib, sys

def parse_blocks(b):
    # b = deflate data (after 10-byte gzip hdr). Walk block headers using a bit reader;
    # for dynamic blocks we can't easily skip without full Huffman decode, so instead
    # use zlib to tell us nothing... Instead, count block boundaries by using
    # zlib.decompressobj per prefix? Too slow. Just report first few bits.
    return None

rtb = "/mnt/c/Users/user/Desktop/apatch/APATCH PORT/porting/build/boottest/rtB-fit.bzImage"
d = open(rtb, "rb").read()
ps = 0x42c4
do = zlib.decompressobj(47)
elf = do.decompress(d[ps:])
stream_len = len(d) - ps - len(do.unused_data)
libdeflate_stream = d[ps:ps + stream_len]

# gzip -9 -n of same elf
import subprocess, tempfile, os
tmp = tempfile.mkdtemp()
elfp = os.path.join(tmp, "v")
open(elfp, "wb").write(elf)
gz = subprocess.run(["gzip", "-9", "-n", "-c", elfp], capture_output=True).stdout

def hdr_bits(b):
    byte = b[10]
    return (byte & 1, (byte >> 1) & 3)

print("libdeflate first block (bfinal,btype):", hdr_bits(libdeflate_stream))
print("gzip      first block (bfinal,btype):", hdr_bits(gz))

# Check if libdeflate stream uses a single static block or dynamic; also check for
# the "length" code usage. A quick sanity: does the kernel inflate maybe fail
# because libdeflate emits a block with BTYPE=10 (dynamic) where HLIT/HDIST/HCLEN
# edge cases? Hard to tell statically.
#
# More productive: TEST with qemu directly. Build two images from the rtB ELF:
#  (1) header-fixed (payload_length=stream_len, init_size derived) + libdeflate stream
#  (2) same header fix + gzip -9 -n stream (needs growing payload into tail slack,
#      payload_length = len(gz), file size stays same)
# We'll do this in the repack fix itself; here just report sizes.
print("libdeflate stream len:", hex(stream_len))
print("gzip stream len:", hex(len(gz)), "fits in max_slot (file-payload_start)?", len(gz) <= len(d) - ps)
