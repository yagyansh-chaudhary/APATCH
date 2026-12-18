#!/usr/bin/env bash
set -u
cd /root/kfetch || exit 1
# The loader is likely in hw/i386/x86.c in much older qemu, or hw/i386/pc.c defines it in
# even older. Let's fetch qemu v6.2 pc.c (where load_linux definitely was):
curl -sL --max-time 40 -o q_pc_62.c "https://cdn.jsdelivr.net/gh/qemu/qemu@v6.2.0/hw/i386/pc.c"
echo "v6.2 pc.c $(stat -c%s q_pc_62.c)"
grep -n "load_linux\|gunzip\|payload" q_pc_62.c | head -20
