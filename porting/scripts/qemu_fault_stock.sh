#!/usr/bin/env bash
# Same deep-dive on STOCK to see what the normal early exception pattern is.
set -u
W=/root/qgrow
BT="/mnt/c/Users/user/Desktop/apatch/APATCH PORT/porting/build/boottest"
timeout 60 qemu-system-x86_64 -m 2048 -kernel "$BT/wsl2-kernel.bzImage" \
  -append "console=ttyS0,115200 nokaslr loglevel=7 earlyprintk=serial,ttyS0,115200" \
  -display none -serial "file:$W/stock_console.txt" -no-reboot \
  -d int,cpu_reset -D "$W/stock.log" >/dev/null 2>&1
echo "stock console=$(stat -c%s "$W/stock_console.txt") log=$(stat -c%s "$W/stock.log")"
grep -n "v=" "$W/stock.log" | head -6
head -3 "$W/stock_console.txt"
