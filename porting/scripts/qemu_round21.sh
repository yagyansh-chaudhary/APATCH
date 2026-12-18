#!/usr/bin/env bash
# Round 21: bisect within chunk C005's range [0x20910d0+5*0x4000, +0x4000) =
# [0x20b10d0? no: A=0x20910d0, chunk5 = 0x20910d0+5*0x4000 = 0x20b10d0 .. 0x20b50d0]
# Wait chunks: C000 = [0x20910d0, 0x20950d0), C001=[0x20950d0,0x20990d0),
# C005 = [0x20b10d0, 0x20b50d0). C000 boots, C005 breaks. Bisect finer: 1KB chunks
# across the whole region [A,B), but only test until break. Actually do binary
# search: test C001..C004.
set -u
W=/root/qemu20work
run() {
  timeout 45 qemu-system-x86_64 -m 2048 -kernel "$2" \
    -append "console=ttyS0,115200 nokaslr loglevel=7" \
    -display none -serial "file:$W/$1.txt" -no-reboot >/dev/null 2>&1
  local c=$(stat -c%s "$W/$1.txt" 2>/dev/null || echo 0)
  echo "$1 console=$c $(grep -m1 -oE 'Linux version [^ ]+|uncompression error' "$W/$1.txt" 2>/dev/null)"
}
for i in 001 002 003 004 005 006 007; do
  f="$W/C${i}.bzImage"
  [ -f "$f" ] && run "C${i}" "$f"
done
