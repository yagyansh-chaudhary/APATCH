#!/usr/bin/env bash
set -u
cd /root/kfetch || exit 1
base="https://cdn.jsdelivr.net/gh/torvalds/linux@v6.18"
curl -sL --max-time 30 -o mkpiggy.c "$base/arch/x86/boot/compressed/mkpiggy.c"
echo "mkpiggy.c $(stat -c%s mkpiggy.c)"
cat mkpiggy.c
