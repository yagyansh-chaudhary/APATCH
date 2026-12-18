#!/usr/bin/env bash
# The shaved patched image reached the KERNEL (64-bit, RIP in kernel text
# 0xffffffff832bd2a1 — same early page fault as stock). Console only has the
# nokaslr banner — kernel started but didn't print to serial within 60s? Stock
# prints "Linux version" at 0.000000. So the patched kernel hangs BEFORE the
# first printk but AFTER decompression — i.e. in start_kernel early, possibly at
# our HOOK (the call to the trampoline/kpimg). The KP runtime should print
# "KP x86: entry reached (pre-validation)" via printk — but printk may not be
# ready that early, OR the kpimg crashed before printing.
#
# Run longer (120s) and with earlyprintk; also check if it eventually prints.
set -u
W=/root/qshave
timeout 120 qemu-system-x86_64 -m 2048 -kernel "$W/shave2.bzImage" \
  -append "console=ttyS0,115200 nokaslr loglevel=8 earlyprintk=serial,ttyS0,115200" \
  -display none -serial "file:$W/shave2_long.txt" -no-reboot >/dev/null 2>&1
echo "console=$(stat -c%s "$W/shave2_long.txt")"
cat "$W/shave2_long.txt" | head -30
