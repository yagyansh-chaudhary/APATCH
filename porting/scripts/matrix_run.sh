#!/usr/bin/env bash
# Run the matrix from matrix.py, booting each with nokaslr for 60s.
set -u
W=/root/qmx
python3 -I /root/kfetch/matrix.py
run() {
  timeout 60 qemu-system-x86_64 -m 2048 -kernel "$2" \
    -append "console=ttyS0,115200 nokaslr loglevel=7" \
    -display none -serial "file:$W/$1.txt" -no-reboot >/dev/null 2>&1
  local c=$(stat -c%s "$W/$1.txt" 2>/dev/null || echo 0)
  local first=$(grep -m1 -oE 'Linux version [^ ]+|uncompression error|System halted|KP x86: [a-z ]*' "$W/$1.txt" 2>/dev/null)
  echo "$1 console=$c | $first"
  rm -f "$2"  # save space
}
python3 -I - "$W/matrix.json" <<'PYEOF' > "$W/order.txt"
import json, sys
for n, sl, f, p in json.load(open(sys.argv[1])):
    print(n)
PYEOF
while read -r v; do
  # rebuild? matrix.py deleted images after run... instead don't delete; rerun matrix.py once
  :
done < "$W/order.txt"
# simpler: rerun matrix (it rebuilds), then boot each without deleting until done
python3 -I /root/kfetch/matrix.py >/dev/null
while read -r v; do
  [ -f "$W/$v.bzImage" ] && run "$v" "$W/$v.bzImage"
done < "$W/order.txt"
