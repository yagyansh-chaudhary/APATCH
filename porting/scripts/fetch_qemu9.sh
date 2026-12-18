#!/usr/bin/env bash
set -u
cd /root/kfetch || exit 1
# qemu 10's x86.c is only 15K, so x86_load_linux must be elsewhere. In qemu 9/10 the
# linux loader was moved to hw/i386/pc.c? we saw pc.c 61K calls x86_load_linux.
# Maybe it's in hw/i386/x86.c in a different branch, or in "hw/i386/pc.c" under
# v9.2 we have 62K. grep that.
grep -n "x86_load_linux\|static void load_linux\|gunzip\|payload" q_hw_i386_pc.c_v9.2.0 2>/dev/null | head -20
ls q_hw_i386_pc.c* 2>/dev/null
# Try more candidate files in v10.2.0
for name in pc.c pc_piix.c pc_q35.c i386.c; do
  code=$(curl -sL --max-time 30 -w "%{http_code}" -o "q10_$name" "https://cdn.jsdelivr.net/gh/qemu/qemu@v10.2.0/hw/i386/$name")
  sz=$(stat -c%s "q10_$name" 2>/dev/null || echo 0)
  echo "$code $sz $name"
  if [ "$sz" -gt 20000 ]; then grep -n "x86_load_linux\|gunzip\|payload_length" "q10_$name" | head; fi
done
