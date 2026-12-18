#!/usr/bin/env bash
set -u
cd /root/kfetch || exit 1
# x86_load_linux declared in x86.h; find the .c that defines it. In qemu 10 it might be
# hw/i386/x86.c but our copy is 15K — check its content for load_linux.
head -50 q_hw_i386_x86.c
echo =====
grep -c "" q_hw_i386_x86.c
