#!/usr/bin/env bash
set -u
cd /root/kfetch || exit 1
base="https://cdn.jsdelivr.net/gh/torvalds/linux@v6.18"
curl -sL --max-time 40 -o build.c "$base/arch/x86/boot/tools/build.c"
sz=$(stat -c%s build.c 2>/dev/null || echo 0)
echo "build.c size=$sz"
if [ "$sz" -gt 5000 ]; then
  grep -n "init_size\|payload_offset\|payload_length\|crc\|INIT_SIZE" build.c
fi
