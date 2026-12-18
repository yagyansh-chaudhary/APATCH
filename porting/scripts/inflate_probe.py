#!/usr/bin/env python3
# Emulate the kernel's PREBOOT inflate (lib/zlib_inflate, raw deflate, window=NULL
# when !flush) on a gzip stream to see whether trailing garbage after the stream
# causes Z_DATA_ERROR. Two modes:
#  A) full payload_length bytes fed (stock header value) -> stock stream + zeros
#  B) only actual stream bytes fed
# We use zlib with raw wbits=-15 and feed exactly; zlib stops at end of deflate
# stream and leaves the rest in unused_data. The kernel version differs: it uses
# its own inflate implementation. But zlib raw inflate should behave the same for
# a well-formed stream. The kernel one FAILED on rtB with trailing zeros, so test
# with a faithful port? Too heavy. Instead: check whether the rtB stream itself is
# well-formed by raw-inflating exactly stream_len bytes and checking we reach
# stream end with all input consumed.
import zlib, struct, sys

def probe(path, label):
    d = open(path, "rb").read()
    ps = 0x42c4
    pl = struct.unpack("<I", d[0x24c:0x250])[0]
    blob = d[ps:ps + pl]
    # gzip hdr is 10 bytes here (FLG=0)
    do = zlib.decompressobj(-15)
    try:
        out = do.decompress(blob[10:])
        out += do.flush()
        consumed = len(blob) - 10 - len(do.unused_data)
        print(f"{label}: raw inflate OK, out={len(out):#x}, deflate stream consumed={consumed:#x}, "
              f"unused={len(do.unused_data):#x}, eof={do.eof}")
        return len(out)
    except Exception as e:
        print(f"{label}: raw inflate FAILED: {e}")
        return None

probe("/mnt/c/Users/user/Desktop/apatch/APATCH PORT/porting/build/boottest/wsl2-kernel.bzImage", "stock")
probe("/mnt/c/Users/user/Desktop/apatch/APATCH PORT/porting/build/boottest/rtB-fit.bzImage", "rtB-fit")

# Now: what does the kernel do with trailing zeros? In kernel zlib_inflate, when
# avail_in hits 0 it calls fill() which is nofill -> returns -1 -> "read error"? No:
# in decompress_kernel, fill=NULL so nofill returns -1, and the loop: if avail_in==0,
# len = fill(...) = -1 <0 -> rc=-1, error("read error"). But that only happens AFTER
# the stream should have ended (Z_STREAM_END). If the deflate stream ends properly,
# zlib_inflate returns Z_STREAM_END and loop exits before needing more input.
# So trailing zeros should be harmless IF the stream is well-formed and ends exactly.
# Test: feed stock stream + 0x6df68 zeros (rtB scenario) to raw inflate:
d = open("/mnt/c/Users/user/Desktop/apatch/APATCH PORT/porting/build/boottest/wsl2-kernel.bzImage", "rb").read()
ps = 0x42c4
stock_stream = d[ps:ps + 0xe978ae]
blob = stock_stream + b"\0" * 0x6df68
do = zlib.decompressobj(-15)
out = do.decompress(blob[10:])
print("stock+zeros raw inflate: out", hex(len(out)), "eof", do.eof, "unused", hex(len(do.unused_data)))
