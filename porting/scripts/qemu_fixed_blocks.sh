#!/usr/bin/env bash
# Convert ld12 stream's FIXED blocks to dynamic? Too complex.
# Instead: use zlib to recompress but FORCE fixed-Huffman-only? zlib has no such
# option. BUT: we can post-process: use Python zlib with strategy Z_FIXED!
# zlib Z_FIXED strategy = use fixed Huffman coding only! Test: compress patched
# elf with zlib level 9, strategy Z_FIXED, gzip wrapper -> size? Probably much
# bigger (fixed codes are less efficient), but let's measure. If it fits the slot
# and boots, we have a winner.
set -u
W=/root/qfix
mkdir -p "$W"
BT="/mnt/c/Users/user/Desktop/apatch/APATCH PORT/porting/build/boottest"
python3 -I - "$BT/wsl2-kernel.bzImage" "$BT/rtB-fit.bzImage" "$W" <<'PYEOF'
import struct, zlib, subprocess, os, sys, tempfile
stock_p, rtb_p, W = sys.argv[1], sys.argv[2], sys.argv[3]
s = bytearray(open(stock_p, "rb").read())
rtb = open(rtb_p, "rb").read()
ps = 0x42c4
pl = struct.unpack("<I", s[0x24c:0x250])[0]
tail = bytes(s[ps + pl:])
do = zlib.decompressobj(47)
elf = do.decompress(rtb[ps:])

PL_SLOT = pl
for lvl in (9, 8, 7, 6):
    for strat, sname in ((zlib.Z_FIXED, "FIXED"), (zlib.Z_DEFAULT_STRATEGY, "DEFAULT"), (zlib.Z_HUFFMAN_ONLY, "HUFF")):
        co = zlib.compressobj(lvl, zlib.DEFLATED, 15 + 16, 8, strat)
        st = co.compress(elf) + co.flush()
        print(f"zlib lvl={lvl} strat={sname}: {len(st):#x} fits={len(st) <= PL_SLOT}")
        if len(st) <= PL_SLOT:
            v = bytearray(s[:ps]) + st + b"\0" * (pl - len(st)) + tail
            struct.pack_into("<I", v, 0x24c, len(st))
            struct.pack_into("<I", v, 0x260, 0x2a4a000)
            open(f"{W}/z{lvl}_{sname}.bzImage", "wb").write(bytes(v))
            print(f"  built z{lvl}_{sname}")
PYEOF
run() {
  timeout 60 qemu-system-x86_64 -m 2048 -kernel "$2" \
    -append "console=ttyS0,115200 nokaslr loglevel=7" \
    -display none -serial "file:$W/$1.txt" -no-reboot >/dev/null 2>&1
  local c=$(stat -c%s "$W/$1.txt" 2>/dev/null || echo 0)
  local first=$(grep -m1 -E "Linux version|uncompression error|System halted|KP x86" "$W/$1.txt" 2>/dev/null | head -c 90)
  echo "$1 console=$c | $first"
}
for f in "$W"/z*.bzImage; do run "$(basename "$f" .bzImage)" "$f"; done
