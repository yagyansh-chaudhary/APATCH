#!/bin/bash
# Full clean rebuild with the fixed codegen, verify no absolute refs, and patch.
set -e

B="/mnt/c/Users/user/Desktop/APATCH PORT/porting/build"
SRC="/mnt/c/Users/user/Desktop/APATCH PORT/KernelPatch"
BUILD="$HOME/build"

rm -rf "$BUILD/KernelPatch"
mkdir -p "$BUILD"
cp -a "$SRC" "$BUILD/KernelPatch"

cd "$BUILD/KernelPatch/kernel"
make x86 X86_PATCH_STAGE=6 2>&1 | grep -E 'error' | sed -n '1,10p'
cd "$BUILD/KernelPatch/tools/build" 2>/dev/null || mkdir -p "$BUILD/KernelPatch/tools/build" && cd "$BUILD/KernelPatch/tools/build"
cmake .. -DCMAKE_BUILD_TYPE=Release >/dev/null 2>&1
make -j"$(nproc)" 2>&1 | tail -3
cp -f kptools "$B/kptools-linux-x86_64" 2>/dev/null || true
cp -f "$BUILD/KernelPatch/kernel/kpimg-x86" "$B/kpimg-x86"
cp -f "$BUILD/KernelPatch/kernel/kpimg-x86.elf" "$B/kpimg-x86.elf"

echo "=== size:"
ls -la "$B/kpimg-x86"
echo "=== absolute data stores (BAD if any):"
objdump -d "$BUILD/KernelPatch/kernel/kpimg-x86.elf" | grep -E 'mov\w*\s+(\$0x[0-9a-f]+)?,?(%r[a-g][x\w]*)\)' | wc -l

echo "=== x86_hook_mem_init disasm:"
# showing for reference (should have no absolute store)
echo ""

cd /home/a/build/KernelPatch/porting/build 2>/dev/null
rm -f wsl-kernel.bzImage wsl-kernel.flat wsl-kernel.patched.bzImage

cp "/mnt/c/Program Files/WSL/tools/kernel" "$B/wsl-kernel.bzImage"
chmod u+w "$B/wsl-kernel.bzImage"

echo "=== patch: ==="
"$B/kptools-linux-x86_64" -p -i "$B/wsl-kernel.bzImage" -k "$B/kpimg-x86" -s "port-superkey-1158" -o "$B/wsl-kernel.patched.bzImage" 2>&1 | tail -10

echo "=== boottest artifacts: ==="
ls -la "$B/wsl-kernel.patched.bzImage"
