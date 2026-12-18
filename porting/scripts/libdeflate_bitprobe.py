#!/usr/bin/env python3
# Pinpoint the first deflate difference between gzip -9 and libdeflate -12 streams
# of the same data, and characterize it: block type, and whether it involves
# a code the kernel's old inflate can't handle (e.g. dynamic block with
# HDIST/HLIT edge, or a distance code > 29, or a length code edge).
# We use a minimal deflate block-header walker; for dynamic blocks we decode the
# Huffman tables enough to walk symbols. That's basically a full inflate... Instead,
# use zlib's decompressobj with unconsumed_tail? Simpler: incremental decompress
# byte-by-byte is too slow.
#
# Pragmatic approach: find first differing byte offset, then show 8 bytes of each
# around it.
import struct, zlib, subprocess, tempfile, os, sys

elf_path = sys.argv[1]
elf = open(elf_path, "rb").read()
gz = subprocess.run(["gzip", "-9", "-n", "-c", elf_path], capture_output=True).stdout
ld = subprocess.run(["libdeflate-gzip", "-12", "-c", elf_path], capture_output=True).stdout
print("gzip", hex(len(gz)), "libdeflate", hex(len(ld)))
n = min(len(gz), len(ld))
i = next((k for k in range(10, n) if gz[k] != ld[k]), None)
print("first diff at stream+", hex(i))
print("gzip  around:", gz[i-4:i+12].hex())
print("libdf around:", ld[i-4:i+12].hex())

# Block header walk: implement a tiny deflate scanner that only reads block
# headers and, for dynamic blocks, reads the code-length code lengths + HLIT/HDIST/HCLEN
# and the RLE-encoded code lengths to find the next block boundary. This requires
# building the code-length Huffman and decoding symbols - doable but long.
# For speed, just report first 3 bits of each stream.
def bits(b, off):
    byte = b[off]
    return byte & 1, (byte >> 1) & 3
print("gzip first block:", bits(gz, 10))
print("libdeflate first block:", bits(ld, 10))
