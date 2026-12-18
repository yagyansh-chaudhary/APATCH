#!/usr/bin/env bash
# Boot the CURRENT rtB-fit with KASLR ON (default) + earlyprintk, and a variant
# with header-fixed (plen=actual stream) + KASLR ON, to see if KASLR changes the
# failure mode. Also boot rtB-fit with nokaslr and -d int to get the first RIP
# (earlier report said uncompression error with nokaslr — confirm).
set -u
W=/root/qkaslr
mkdir -p "$W"
BT="/mnt/c/Users/user/Desktop/apatch/APATCH PORT/porting/build/boottest"
python3 -I - "$BT/rtB-fit.bzImage" "$W" <<'PYEOF'
import struct, sys
b = bytearray(open(sys.argv[1], "rb").read())
struct.pack_into("<I", b, 0x24c, 0xe29946)  # actual stream len
struct.pack_into("<I", b, 0x260, 0x2a4a000)
open(f"{sys.argv[2]}/rtB_hdrfix.bzImage", "wb").write(bytes(b))
print("built rtB_hdrfix")
PYEOF
run() { # name kernel extra-append
  timeout 60 qemu-system-x86_64 -m 2048 -kernel "$2" \
    -append "console=ttyS0,115200 loglevel=7 earlyprintk=serial,ttyS0,115200 $3" \
    -display none -serial "file:$W/$1.txt" -no-reboot \
    -d int,cpu_reset -D "$W/$1.log" >/dev/null 2>&1
  local c=$(stat -c%s "$W/$1.txt" 2>/dev/null || echo 0)
  local first=$(grep -m1 -E "Linux version|uncompression error|System halted|KP x86|KASLR" "$W/$1.txt" 2>/dev/null | head -c 100)
  local exc=$(grep -m2 "v=" "$W/$1.log" 2>/dev/null | head -c 200)
  echo "$1 console=$c | $first | exc: $exc"
}
run rtBfit_kaslr "$BT/rtB-fit.bzImage" ""
run rtBfit_nokaslr "$BT/rtB-fit.bzImage" "nokaslr"
run hdrfix_kaslr "$W/rtB_hdrfix.bzImage" ""
run hdrfix_nokaslr "$W/rtB_hdrfix.bzImage" "nokaslr"
run stock_kaslr "$BT/wsl2-kernel.bzImage" ""
