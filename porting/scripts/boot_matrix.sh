#!/usr/bin/env bash
# Boot every image in /root/qmx (nokaslr, 60s), print one-line results. Images are
# passed only as -kernel path args.
set -u
W=/root/qmx
for img in "$W"/*.bzImage; do
  n=$(basename "$img" .bzImage)
  timeout 60 qemu-system-x86_64 -m 2048 -kernel "$img" \
    -append "console=ttyS0,115200 nokaslr loglevel=7" \
    -display none -serial "file:$W/$n.txt" -no-reboot >/dev/null 2>&1
  c=$(stat -c%s "$W/$n.txt" 2>/dev/null || echo 0)
  first=$(grep -m1 -E "Linux version|uncompression error|System halted|KP x86" "$W/$n.txt" 2>/dev/null | head -c 90)
  echo "$n console=$c | $first"
done
