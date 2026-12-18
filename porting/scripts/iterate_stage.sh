#!/bin/bash
# Fast boot-bisect iteration: rebuild the x86 payload at stage $1, patch the
# WSL2 kernel, and stage the result for the boot test. kptools is reused.
set -e
B="/mnt/c/Users/user/Desktop/APATCH PORT/porting/build"
KPT="$B/kptools-linux-x86_64"
SRC_BZ="$B/wsl-kernel.bzImage"
PATCHED="$B/wsl-kernel.patched.bzImage"
STAGE=${1:-0}
SUB=${2:-3}

cp -f "/mnt/c/Users/user/Desktop/APATCH PORT/KernelPatch/kernel/Makefile" ~/build/KernelPatch/kernel/
cp -f "/mnt/c/Users/user/Desktop/APATCH PORT/KernelPatch/kernel/x86/x86_runtime.c" ~/build/KernelPatch/kernel/x86/
cp -f "/mnt/c/Users/user/Desktop/APATCH PORT/KernelPatch/kernel/x86/hook.c" ~/build/KernelPatch/kernel/x86/
cp -f "/mnt/c/Users/user/Desktop/APATCH PORT/KernelPatch/tools/x86_64.c" ~/build/KernelPatch/tools/

cd ~/build/KernelPatch/kernel
make clean >/dev/null 2>&1
echo "=== building payload stage $STAGE sub $SUB ==="
make x86 X86_PATCH_STAGE=$STAGE X86_PATCH_SUB=$SUB 2>&1 | grep -E 'error:|Error:|undefined' && { echo "BUILD FAILED"; exit 1; }
ls -la kpimg-x86
cp -f kpimg-x86 "$B/kpimg-x86"

echo "=== patching (stage $STAGE) ==="
"$KPT" -p -i "$SRC_BZ" -k "$B/kpimg-x86" -s "port-superkey-1158" -o "$PATCHED" 2>&1 | grep -E 'injected|compressed|repacked|patch done|error|loge'
ls -la "$PATCHED"
echo "STAGED stage $STAGE FOR BOOT TEST"
