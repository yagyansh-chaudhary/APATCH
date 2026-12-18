#!/usr/bin/env bash
# Shaved PATCHED elf (rtB) + ld9 fits slot (0xe24950) but console=0. So the blob
# content breaks the boot even when the stream fits. Capture the fault with
# -d int on shave2.
set -u
W=/root/qshave
timeout 60 qemu-system-x86_64 -m 2048 -kernel "$W/shave2.bzImage" \
  -append "console=ttyS0,115200 nokaslr loglevel=7 earlyprintk=serial,ttyS0,115200" \
  -display none -serial "file:$W/shave2_console.txt" -no-reboot \
  -d int,cpu_reset -D "$W/shave2.log" >/dev/null 2>&1
echo "console=$(stat -c%s "$W/shave2_console.txt") log=$(stat -c%s "$W/shave2.log")"
grep -n "v=" "$W/shave2.log" | head -8
echo ===
head -5 "$W/shave2_console.txt"
echo === context around first exception ===
sed -n "$(grep -n 'v=' "$W/shave2.log" | head -1 | cut -d: -f1),+16p" "$W/shave2.log"
