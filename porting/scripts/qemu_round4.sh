#!/usr/bin/env bash
set -u
W=/root/qemu4work
BT="/mnt/c/Users/user/Desktop/apatch/APATCH PORT/porting/build/boottest"
python3 -I /root/kfetch/repack_sim.py
run() {
  timeout 60 qemu-system-x86_64 -m 2048 -kernel "$2" \
    -append "console=ttyS0,115200 nokaslr loglevel=7" \
    -display none -serial "file:$W/$1.txt" -no-reboot >/dev/null 2>&1
  echo "$1 rc=$? console=$(stat -c%s "$W/$1.txt" 2>/dev/null)"
  head -3 "$W/$1.txt" 2>/dev/null
}
for v in ctrl_stock cur_ld12 fix_ld12 fix_gz9 fix_zop; do
  [ -f "$W/$v.bzImage" ] && run "$v" "$W/$v.bzImage"
done
