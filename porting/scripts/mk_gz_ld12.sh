#!/usr/bin/env bash
set -u
W=/root/qcmp
mkdir -p "$W"
BT="/mnt/c/Users/user/Desktop/apatch/APATCH PORT/porting/build/boottest"
python3 -I - "$BT/wsl2-kernel.bzImage" "$W" <<'PYEOF'
import struct, zlib, subprocess, os, sys, tempfile
stock_p, W = sys.argv[1], sys.argv[2]
s = open(stock_p, "rb").read()
ps = 0x42c4
do = zlib.decompressobj(47)
elf = do.decompress(s[ps:])
tmp = tempfile.mkdtemp(); elfp = os.path.join(tmp, "v"); open(elfp, "wb").write(elf)
gz = subprocess.run(["gzip", "-9", "-n", "-c", elfp], capture_output=True).stdout
ld = subprocess.run(["libdeflate-gzip", "-12", "-c", elfp], capture_output=True, timeout=900).stdout
open(f"{W}/gz9.gz", "wb").write(gz)
open(f"{W}/ld12.gz", "wb").write(ld)
print("gz9", hex(len(gz)), "ld12", hex(len(ld)))
PYEOF
timeout 550 python3 -I /root/kfetch/deflate_walk3.py "$W/gz9.gz" "$W/ld12.gz" 2>&1 | tail -12
