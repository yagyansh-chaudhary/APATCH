#!/usr/bin/env bash
set -u
W=/root/qemu17work
mkdir -p "$W"
BT="/mnt/c/Users/user/Desktop/apatch/APATCH PORT/porting/build/boottest"
python3 -I - "$BT/rtB-fit.bzImage" "$W" <<'PYEOF'
import struct, zlib, subprocess, os, sys, tempfile
rtb = open(sys.argv[1], "rb").read()
ps = 0x42c4
do = zlib.decompressobj(47)
elf = do.decompress(rtb[ps:])
tmp = tempfile.mkdtemp(); elfp = os.path.join(tmp, "v"); open(elfp, "wb").write(elf)
W = sys.argv[2]
for name, lvl in (("ld9", "-9"), ("ld10", "-10"), ("ld12", "-12")):
    st = subprocess.run(["libdeflate-gzip", lvl, "-c", elfp], capture_output=True, timeout=900).stdout
    open(os.path.join(W, name + ".gz"), "wb").write(st)
    print(name, hex(len(st)))
PYEOF
timeout 550 python3 -I /root/kfetch/walk2.py "$W/ld9.gz" "$W/ld10.gz" 2>&1 | tail -8
