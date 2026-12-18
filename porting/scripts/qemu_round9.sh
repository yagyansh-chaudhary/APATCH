#!/usr/bin/env bash
# Round 9: for each variant, boot BOTH nokaslr and KASLR-on, capture console,
# and grep for KP line / Linux version / uncompression error.
set -u
W=/root/qemu9work
mkdir -p "$W"
BT="/mnt/c/Users/user/Desktop/apatch/APATCH PORT/porting/build/boottest"
cp /root/qemu8work/*_patched.bzImage "$W/" 2>/dev/null
cp /root/qemu3work/rtB_hdrfix.bzImage "$W/" 2>/dev/null
cp "$BT/rtB-fit.bzImage" "$W/" 2>/dev/null
cp "$BT/wsl2-kernel.bzImage" "$W/stock.bzImage"

run() { # name kernel kaslr(0/1)
  local app="console=ttyS0,115200 loglevel=7"
  [ "$3" = "0" ] && app="$app nokaslr"
  timeout 60 qemu-system-x86_64 -m 2048 -kernel "$2" \
    -append "$app" -display none -serial "file:$W/$1.txt" -no-reboot >/dev/null 2>&1
  echo "$1 rc=$? console=$(stat -c%s "$W/$1.txt" 2>/dev/null)"
  grep -m3 -E "Linux version|KP x86|uncompression error|System halted" "$W/$1.txt" 2>/dev/null
}
for v in ld8_patched ld9_patched ld10_patched ld11_patched rtB_hdrfix; do
  run "${v}_nokaslr" "$W/$v.bzImage" 0
  run "${v}_kaslr" "$W/$v.bzImage" 1
done
run stock_nokaslr "$W/stock.bzImage" 0
run stock_kaslr "$W/stock.bzImage" 1
run rtBfit_kaslr "$W/rtB-fit.bzImage" 1
