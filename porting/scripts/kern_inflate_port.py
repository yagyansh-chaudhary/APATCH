#!/usr/bin/env python3
# Faithful behavioral port of the kernel's PREBOOT inflate loop as used by
# __gunzip: feed the whole payload (payload_length bytes) at once with raw
# deflate (wbits=-15), window disabled. We emulate "window disabled" by using
# zlib raw inflate (it doesn't matter for correctness of well-formed streams).
# The kernel difference that matters: kernel's inflate.c is zlib 1.1.3-era and
# does not handle all dynamic-block edge cases? Instead of guessing, we compile
# the ACTUAL kernel inflate sources (inftrees.c, inffast.c, inflate.c) in a
# harness with STATIC/PREBOOT defines and run both streams through __gunzip's
# exact logic. This gives a definitive yes/no for "kernel inflate accepts stream".
import os, subprocess, sys

K = "/root/kfetch"
# fetch zlib_inflate sources
base = "https://cdn.jsdelivr.net/gh/torvalds/linux@v6.18/lib/zlib_inflate"
files = ["inflate.c", "inftrees.c", "inffast.c", "infutil.c", "inffixed.h", "inflate.h", "inftrees.h", "infutil.h", "zutil.h"]
os.makedirs(f"{K}/zi", exist_ok=True)
for f in files:
    url = f"{base}/{f}"
    subprocess.run(["curl", "-sL", "--max-time", "30", "-o", f"{K}/zi/{f}", url], check=False)
for f in files:
    p = f"{K}/zi/{f}"
    print(f, os.path.getsize(p) if os.path.exists(p) else "MISSING")
