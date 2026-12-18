#!/bin/bash
cd /home/a/build/KernelPatch/kernel
START=$(nm kpimg-x86.elf | grep " T x86_runtime_start" | cut -d" " -f1)
END=$(nm kpimg-x86.elf | grep " T x86_patch_init" | cut -d" " -f1)
echo "start=0x$START end=0x$END"
objdump -d kpimg-x86.elf | awk -v s="$START" -v e="$END" '
  BEGIN { p=0 }
  $1 == sprintf("%s", sprintf("%x", strtonum("0x" s))) ":" { p=1 }
  p { print }
  $1 == sprintf("%x", strtonum("0x" e) - 1) ":" { exit }
' | tail -50
