#!/usr/bin/env bash
set -u
cd /root/kfetch || exit 1
# x86.c never had the loader. In older qemu (v8), x86_load_linux was in hw/i386/pc.c.
# Our q_hw_i386_pc.c_v8.2.0 is 65K — grep it:
grep -n "x86_load_linux\|gunzip\|payload_length\|payload_offset\|setup_sects\|init_size" q_hw_i386_pc.c_v8.2.0 | head -40
