#!/usr/bin/env bash
# Round 11: decode WHY ld9_patched gives console=0 while ld9 (stock elf) printed.
# Use -d int,cpu_reset to capture first exception RIP, plus debugcon.
set -u
W=/root/qemu11work
mkdir -p "$W"
BT="/mnt/c/Users/user/Desktop/apatch/APATCH PORT/porting/build/boottest"
cp /root/qemu10work/ld9p_tailkeep.bzImage "$W/" 2>/dev/null
cp /root/qemu7work/ld9.bzImage "$W/ld9_stock.bzImage" 2>/dev/null
run_dbg() {
  timeout 60 qemu-system-x86_64 -m 2048 -kernel "$2" \
    -append "console=ttyS0,115200 nokaslr loglevel=7 earlyprintk=serial,ttyS0,115200" \
    -display none -serial "file:$W/$1_console.txt" -no-reboot \
    -debugcon "file:$W/$1_debugcon.txt" -global isa-debugcon.iobase=0x402 \
    -d int,cpu_reset -D "$W/$1.log" >/dev/null 2>&1
  echo "$1 rc=$? console=$(stat -c%s "$W/$1_console.txt" 2>/dev/null) log=$(stat -c%s "$W/$1.log" 2>/dev/null) dbg=$(stat -c%s "$W/$1_debugcon.txt" 2>/dev/null)"
  head -3 "$W/$1_console.txt" 2>/dev/null
  tail -5 "$W/$1.log" 2>/dev/null
}
run_dbg ld9p "$W/ld9p_tailkeep.bzImage"
run_dbg ld9stock "$W/ld9_stock.bzImage"
