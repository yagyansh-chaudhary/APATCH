#!/usr/bin/env python3
# Faithful port of the kernel PREBOOT zlib_inflate (lib/zlib_inflate/inflate.c +
# inftrees.c + inffast.c) semantics is heavy; instead, we replicate the exact
# control flow of __gunzip in lib/decompress_inflate.c using zlib raw inflate
# with the same call pattern, and critically: feed input in ONE shot with avail_in
# = input_len (payload_length) and see what happens with trailing zeros when the
# kernel's inflate implementation would return Z_STREAM_END.
#
# Key difference kernel vs zlib: kernel zlib_inflate with state->wsize=0/window=NULL
# (set by __gunzip when !flush) skips window checks. Should still hit Z_STREAM_END.
#
# The REAL kernel difference: inffast.c may consume input differently. But the
# reported symptom (uncompression error) means zlib_inflate returned something
# other than Z_OK/Z_STREAM_END. That happens on malformed stream OR ... let's test
# the actual rtB deflate stream with the kernel's own inflate by compiling
# lib/decompress_inflate.c's inflate in a small harness? Too heavy for now.
#
# Simpler decisive test: compare the rtB stream against a GNU gzip -9 -n stream of
# the SAME (rtB) ELF. If they differ only trivially and gzip's boots, use gzip.
import zlib, struct, subprocess, tempfile, os, sys

rtb = "/mnt/c/Users/user/Desktop/apatch/APATCH PORT/porting/build/boottest/rtB-fit.bzImage"
d = open(rtb, "rb").read()
ps = 0x42c4
pl = struct.unpack("<I", d[0x24c:0x250])[0]
do = zlib.decompressobj(47)
elf = do.decompress(d[ps:])
stream_len = len(d) - ps - len(do.unused_data)
rtb_stream = d[ps:ps + stream_len]
print("rtB stream len", hex(stream_len), "hdr", rtb_stream[:10].hex())

tmp = tempfile.mkdtemp(prefix="rtb")
elfp = os.path.join(tmp, "v")
open(elfp, "wb").write(elf)
gz = subprocess.run(["gzip", "-9", "-n", "-c", elfp], capture_output=True).stdout
print("gzip -9 -n of rtB elf:", hex(len(gz)), "hdr", gz[:10].hex(), "fits payload_length slot?", len(gz) <= pl)
# does gzip stream fit the ORIGINAL slot (stock payload_length)?
print("gz <= stock slot 0xe978ae?", len(gz) <= 0xe978ae)
# how much smaller than rtB's zlib stream?
print("gz vs rtB stream diff:", hex(len(gz) - stream_len))
