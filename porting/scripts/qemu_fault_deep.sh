#!/usr/bin/env bash
# Deep-dive the ld9_grow boot: capture -d int,cpu_reset log and debugcon, find the
# FIRST exception and the RIP; map RIP to the ZO decompressor or the vmlinux.
# ZO is loaded at some address; with nokaslr the decompressed kernel goes to
# LOAD_PHYSICAL_ADDR=0x1000000, and the ZO (decompressor) runs from its load
# address (prot_addr+setup_size region ~0x100000-ish? actually qemu loads the
# whole thing at prot_addr=0x100000? For -kernel, qemu loads setup at 0x10000
# and kernel at prot_addr). EIP 0xf97bc1 earlier is in the ZO (loaded near
# 0xf8xxxx?). Let's get the first few exceptions.
set -u
W=/root/qgrow
timeout 60 qemu-system-x86_64 -m 2048 -kernel "$W/ld9_grow.bzImage" \
  -append "console=ttyS0,115200 nokaslr loglevel=7 earlyprintk=serial,ttyS0,115200" \
  -display none -serial "file:$W/deep_console.txt" -no-reboot \
  -debugcon "file:$W/deep_debugcon.txt" -global isa-debugcon.iobase=0x402 \
  -d int,cpu_reset -D "$W/deep.log" >/dev/null 2>&1
echo "console=$(stat -c%s "$W/deep_console.txt") debugcon=$(stat -c%s "$W/deep_debugcon.txt") log=$(stat -c%s "$W/deep.log")"
echo "=== debugcon (first 40 lines) ==="
head -40 "$W/deep_debugcon.txt"
echo "=== first exceptions ==="
grep -n "v=" "$W/deep.log" | head -10
echo "=== console ==="
head -10 "$W/deep_console.txt"
