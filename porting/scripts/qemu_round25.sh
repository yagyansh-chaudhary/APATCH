#!/usr/bin/env bash
# Round 25: K028 (0x1c00) boots, K031 (0x1f00) breaks. Bisect K029, K030.
# The breaking offset is in [0x20950d0+0x1c00, 0x20950d0+0x2000) = blob offset
# [0x5c00, 0x6000). Dump rtb bytes there to identify the construct.
set -u
W=/root/qemu23work
run() {
  timeout 45 qemu-system-x86_64 -m 2048 -kernel "$2" \
    -append "console=ttyS0,115200 nokaslr loglevel=7" \
    -display none -serial "file:$W/$1.txt" -no-reboot >/dev/null 2>&1
  local c=$(stat -c%s "$W/$1.txt" 2>/dev/null || echo 0)
  echo "$1 console=$c $(grep -m1 -oE 'Linux version [^ ]+' "$W/$1.txt" 2>/dev/null)"
}
for i in 029 030; do
  f="$W/K${i}.bzImage"
  [ -f "$f" ] && run "K${i}" "$f"
done
# dump the bytes
python3 -I - "/mnt/c/Users/user/Desktop/apatch/APATCH PORT/porting/build/boottest/rtB-fit.bzImage" <<'PYEOF'
import struct, zlib, sys
rtb = open(sys.argv[1], "rb").read()
ps = 0x42c4
do = zlib.decompressobj(47)
elf = do.decompress(rtb[ps:])
for off in (0x2095cd0, 0x2095d00, 0x2095e00, 0x2095f00):
    print(hex(off), "blob+", hex(off - 0x20910d0), ":", elf[off:off+32].hex())
PYEOF
