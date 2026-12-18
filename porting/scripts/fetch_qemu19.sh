#!/usr/bin/env bash
set -u
cd /root/kfetch || exit 1
# x86_load_linux is defined in hw/i386/x86.c in qemu <= 6? Let's fetch v6.2 x86.c:
curl -sL --max-time 40 -o q_x86_62.c "https://cdn.jsdelivr.net/gh/qemu/qemu@v6.2.0/hw/i386/x86.c"
echo "v6.2 x86.c $(stat -c%s q_x86_62.c)"
grep -n "x86_load_linux\|gunzip\|payload_length\|payload_offset" q_x86_62.c | head -30
