#!/usr/bin/env bash
set -u
cd /root/kfetch/zi || exit 1
# zutil.h is at include/linux/zutil.h in the kernel tree
for f in zutil.h; do
  curl -sL --max-time 30 -o "$f" "https://cdn.jsdelivr.net/gh/torvalds/linux@v6.18/include/linux/$f"
  echo "$f $(stat -c%s "$f")"
done
head -3 zutil.h
