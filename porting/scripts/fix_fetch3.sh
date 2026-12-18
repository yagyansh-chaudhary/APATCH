#!/usr/bin/env bash
set -u
cd /root/kfetch || exit 1
curl -sL --max-time 30 -o linux/zconf.h "https://cdn.jsdelivr.net/gh/torvalds/linux@v6.18/include/linux/zconf.h"
echo "zconf.h $(stat -c%s linux/zconf.h)"
gcc -O1 -o harness/kerninflate harness/harness.c -I . -I zi 2>&1 | head -30
ls -la harness/kerninflate 2>/dev/null && echo BUILD_OK
