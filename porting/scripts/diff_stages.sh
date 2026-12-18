#!/bin/bash
# Byte-diff the stage-2 (booting) and stage-30 (crashing) payload blobs to find
# every structural difference beyond the expected few code bytes.
set -e
cp -f "/mnt/c/Users/user/Desktop/APATCH PORT/KernelPatch/kernel/Makefile" /home/a/build/KernelPatch/kernel/
cp -f "/mnt/c/Users/user/Desktop/APATCH PORT/KernelPatch/kernel/x86/x86_runtime.c" /home/a/build/KernelPatch/kernel/x86/
cp -f "/mnt/c/Users/user/Desktop/APATCH PORT/KernelPatch/kernel/x86/hook.c" /home/a/build/KernelPatch/kernel/x86/

cd /home/a/build/KernelPatch/kernel
make clean >/dev/null 2>&1
make x86 X86_PATCH_STAGE=2 >/dev/null 2>&1
cp -f kpimg-x86 /tmp/kpimg-stage2
cp -f kpimg-x86.elf /tmp/kpimg-stage2.elf
make clean >/dev/null 2>&1
make x86 X86_PATCH_STAGE=30 >/dev/null 2>&1
cp -f kpimg-x86 /tmp/kpimg-stage30
cp -f kpimg-x86.elf /tmp/kpimg-stage30.elf

echo "=== sizes ==="
ls -la /tmp/kpimg-stage2 /tmp/kpimg-stage30
echo ""
echo "=== differing byte ranges (first 40) ==="
cmp -l /tmp/kpimg-stage2 /tmp/kpimg-stage30 | awk '{print $1}' | awk 'NR==1{prev=$1; start=$1; prev2=$1; next} {if ($1 > prev2 + 16) {print start" - "prev2" ("prev2-start+1" bytes)"; start=$1} prev2=$1} END{print start" - "prev2" ("prev2-start+1" bytes)"}' | head -40
echo ""
echo "=== total differing bytes ==="
cmp -l /tmp/kpimg-stage2 /tmp/kpimg-stage30 | wc -l
