#!/usr/bin/env bash
set -u
cd /root/kfetch || exit 1
# In qemu v9.2 pc.c (62K) we have xen_load_linux calling x86_load_linux. The definition
# of x86_load_linux in qemu <= 9 is in hw/i386/x86.c... but our v10.2.0 x86.c lacks it.
# Fetch v9.2.0 x86.c and grep:
curl -sL --max-time 30 -o q_x86_92.c "https://cdn.jsdelivr.net/gh/qemu/qemu@v9.2.0/hw/i386/x86.c"
echo "v9.2 x86.c $(stat -c%s q_x86_92.c)"
grep -n "x86_load_linux\|gunzip\|payload_length\|payload_offset\|init_size" q_x86_92.c | head -30
