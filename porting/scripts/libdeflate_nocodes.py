#!/usr/bin/env python3
# Test: libdeflate -12 with --no-name? Not it. Check libdeflate-gzip options:
# does it have a flag to avoid certain constructs? Actually libdeflate gzip writes
# dynamic blocks too. The difference may be: libdeflate uses "greedy" parsing with
# different match choices — perfectly valid. The kernel inflate is standard zlib
# 1.2.3-based; it handles all valid streams. So why would qemu fail?
#
# ALTERNATIVE HYPOTHESIS: the qemu failure is NOT the deflate stream at all.
# Recall round-1: stock_ld12 (tail zeroed) failed; round-2: stock_ld12k (tail
# verbatim) ALSO failed; stock_gz9k (gzip -9 -n = byte-identical stream to stock,
# payload_length rewritten to SAME value 0xe978ae) BOOTED. Wait — stock_gz9k
# has payload_length = 0xe978ae = stock value, stream identical -> file should be
# byte-identical to stock except... we zeroed [ps+len, ps+pl) which is empty since
# len==pl. So stock_gz9k == stock exactly. That's why it booted: it IS stock.
# And stock_ld12k differs from stock ONLY in payload bytes + payload_length field.
# It failed. So the libdeflate stream itself is rejected by the boot decompressor
# under qemu -kernel. But our harness (real kernel inflate) accepted it!
#
# Difference: harness fed the stream with avail_in = payload_length (0xe1b577,
# exact). qemu feeds... what? Let's check qemu's loader: hw/i386/x86.c
# load_linux(): it uses the header payload_offset/payload_length? Or does it
# just decompress the whole file from payload_start? If qemu passes MORE bytes
# (e.g. to EOF), the kernel gunzip gets trailing data AFTER the deflate stream
# end but within avail_in — that is fine (stops at Z_STREAM_END). BUT if qemu
# passes FEWER bytes (e.g. it clamps to something), the stream is truncated ->
# inflate runs out of input mid-stream -> avail_in==0 -> nofill -> "read error".
#
# Let's fetch qemu's x86 loader source to see exactly what length it passes.
import subprocess
base = "https://cdn.jsdelivr.net/gh/qemu/qemu@v10.2.0"
for f in ["hw/i386/x86.c", "hw/i386/pc.c"]:
    out = "/root/kfetch/" + f.replace("/", "_")
    subprocess.run(["curl", "-sL", "--max-time", "30", "-o", out, f"{base}/{f}"], check=False)
    import os
    print(out, os.path.getsize(out))
