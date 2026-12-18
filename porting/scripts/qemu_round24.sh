#!/usr/bin/env bash
# Round 24: K016 (blob chunk0 + first 0x1000 of chunk1) boots; K032 (0x2000) breaks.
# Bisect [0x20950d0+0x1000, 0x20950d0+0x2000) in 0x100 steps: K017..K031.
set -u
W=/root/qemu23work
run() {
  timeout 45 qemu-system-x86_64 -m 2048 -kernel "$2" \
    -append "console=ttyS0,115200 nokaslr loglevel=7" \
    -display none -serial "file:$W/$1.txt" -no-reboot >/dev/null 2>&1
  local c=$(stat -c%s "$W/$1.txt" 2>/dev/null || echo 0)
  echo "$1 console=$c $(grep -m1 -oE 'Linux version [^ ]+' "$W/$1.txt" 2>/dev/null)"
}
for i in 017 020 024 028 031 032; do
  f="$W/K${i}.bzImage"
  [ -f "$f" ] && run "K${i}" "$f"
done
