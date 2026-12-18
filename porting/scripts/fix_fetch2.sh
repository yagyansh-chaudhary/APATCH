#!/usr/bin/env bash
set -u
cd /root/kfetch || exit 1
mkdir -p linux
curl -sL --max-time 30 -o linux/zlib.h "https://cdn.jsdelivr.net/gh/torvalds/linux@v6.18/include/linux/zlib.h"
echo "linux/zlib.h $(stat -c%s linux/zlib.h)"
# decompress/inflate.h for struct definitions if needed
curl -sL --max-time 30 -o linux/decompress.h "https://cdn.jsdelivr.net/gh/torvalds/linux@v6.18/include/linux/decompress/mm.h" 2>/dev/null
mkdir -p linux/decompress
curl -sL --max-time 30 -o linux/decompress/mm.h "https://cdn.jsdelivr.net/gh/torvalds/linux@v6.18/include/linux/decompress/mm.h"
echo "mm.h $(stat -c%s linux/decompress/mm.h)"
# Also fetch decompress/inflate.h
curl -sL --max-time 30 -o linux/decompress/inflate.h "https://cdn.jsdelivr.net/gh/torvalds/linux@v6.18/include/linux/decompress/inflate.h"
echo "inflate.h $(stat -c%s linux/decompress/inflate.h)"
gcc -O1 -o harness/kerninflate harness/harness.c -I . -I zi 2>&1 | head -30
ls -la harness/kerninflate 2>/dev/null && echo BUILD_OK
