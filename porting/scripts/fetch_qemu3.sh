#!/usr/bin/env bash
set -u
cd /root/kfetch || exit 1
# x86_load_linux lives in hw/i386/x86.c in newer qemu but the file we got is small (15K) —
# maybe the loader is in a separate file now. Search: try hw/i386/pc_sysfw? No.
# Use GitHub code search via jsdelivr is not possible; instead clone shallow? Too big.
# Try: the function x86_load_linux may be in hw/i386/x86.c but the 15K file is the whole thing?
grep -n "x86_load_linux" q_hw_i386_x86.c | head
echo ===
# In qemu 10, maybe it is in hw/i386/x86.c under a different name, or in pc.c.
curl -sL --max-time 40 -o q_pc_10.c "https://cdn.jsdelivr.net/gh/qemu/qemu@v10.2.0/hw/i386/pc.c"
echo "pc.c $(stat -c%s q_pc_10.c)"
grep -n "x86_load_linux\|load_linux" q_pc_10.c | head
