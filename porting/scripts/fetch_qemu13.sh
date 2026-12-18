#!/usr/bin/env bash
set -u
cd /root/kfetch || exit 1
# page 2 empty -> all files listed on page 1. x86.c is there but small. So in v10.2.0
# x86_load_linux must be defined in x86.c... but our x86.c is 15K and grep found nothing.
# Wait: maybe grep failed because we grepped q_hw_i386_x86.c (older fetch). Check the fresh one:
grep -n "x86_load_linux" q_x86_try.c q_x86_try2.c q_x86_full.c 2>/dev/null | head
# If truly absent, the definition may be in hw/i386/pc.c of v10.2.0 under a static name and
# x86_load_linux is a wrapper. Download full pc.c and grep for gunzip:
grep -n "gunzip\|GZIP\|0x1f, 0x8b\|8b\|payload" q10_pc.c | head -20
