#!/usr/bin/env bash
# qemu2_run2.sh — rerun rtB-fit under qemu with nokaslr so exception RIPs are
# static addresses resolvable against the payload vmlinux. Also capture a longer
# -d int,cpu_reset log and a guest-log via -debugcon. Kernel passed only as
# -kernel file argument; never executed directly.
set -u
BT="/mnt/c/Users/user/Desktop/apatch/APATCH PORT/porting/build/boottest"
RTBFIT="$BT/rtB-fit.bzImage"
STOCK="$BT/wsl2-kernel.bzImage"
APPEND="console=ttyS0,115200 earlyprintk=serial,ttyS0,115200 loglevel=7 nokaslr"

# (e) rtB-fit with nokaslr, exception log
timeout 45 qemu-system-x86_64 -m 2048 -kernel "$RTBFIT" -append "$APPEND" \
  -display none -serial "file:$BT/qemu2_e_console.txt" -no-reboot \
  -d int,cpu_reset -D "$BT/qemu2_e.log" >/dev/null 2>&1
echo "rc_e=$? elog=$(stat -c%s "$BT/qemu2_e.log" 2>/dev/null) econsole=$(stat -c%s "$BT/qemu2_e_console.txt" 2>/dev/null)"

# (f) stock with nokaslr, exception log, as control
timeout 45 qemu-system-x86_64 -m 2048 -kernel "$STOCK" -append "$APPEND" \
  -display none -serial "file:$BT/qemu2_f_console.txt" -no-reboot \
  -d int,cpu_reset -D "$BT/qemu2_f.log" >/dev/null 2>&1
echo "rc_f=$? flog=$(stat -c%s "$BT/qemu2_f.log" 2>/dev/null) fconsole=$(stat -c%s "$BT/qemu2_f_console.txt" 2>/dev/null)"

# (g) rtB-fit with -d in_asm to see where execution goes (first 2000 blocks), plus int
timeout 45 qemu-system-x86_64 -m 2048 -kernel "$RTBFIT" -append "$APPEND" \
  -display none -serial "file:$BT/qemu2_g_console.txt" -no-reboot \
  -d int,cpu_reset,in_asm -D "$BT/qemu2_g.log" >/dev/null 2>&1
echo "rc_g=$? glog=$(stat -c%s "$BT/qemu2_g.log" 2>/dev/null)"

# (h) rtB-fit with debugcon (isa-debugcon) in case kernel uses it
timeout 45 qemu-system-x86_64 -m 2048 -kernel "$RTBFIT" -append "$APPEND" \
  -display none -serial "file:$BT/qemu2_h_console.txt" -no-reboot \
  -debugcon "file:$BT/qemu2_h_debugcon.txt" -global isa-debugcon.iobase=0x402 \
  -d int,cpu_reset -D "$BT/qemu2_h.log" >/dev/null 2>&1
echo "rc_h=$? hlog=$(stat -c%s "$BT/qemu2_h.log" 2>/dev/null) hdbg=$(stat -c%s "$BT/qemu2_h_debugcon.txt" 2>/dev/null)"
ls -la "$BT"/qemu2_[efgh]* 2>/dev/null
