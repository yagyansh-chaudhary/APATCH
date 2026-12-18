#!/bin/bash
# Static (non-boot) test battery for rebuilt APatch x86 payloads.
# Input kernel image is untrusted test data; we only pass its path to kptools.
set -u
B="/mnt/c/Users/user/Desktop/apatch/APATCH PORT/porting/build"
KPTOOLS="$B/kptools-linux-x86_64"
KPIMG64="$B/kpimg-x86"
KPIMG32="$B/kpimg-x86_32"
KERNEL="$B/wsl-kernel.bzImage"
SCRATCH="/tmp/apatch-battery-1"
rm -rf "$SCRATCH"; mkdir -p "$SCRATCH"; cd "$SCRATCH"

echo "### scratch: $SCRATCH"
echo "### kernel: $KERNEL"; ls -la "$KERNEL"
echo "### kpimg-x86: $KPIMG64"; ls -la "$KPIMG64"
echo "### kpimg-x86_32: $KPIMG32"; ls -la "$KPIMG32"
sha256sum "$KERNEL" "$KPIMG64" "$KPIMG32"

echo
echo "===== (a) patch basic ====="
"$KPTOOLS" -p -i "$KERNEL" -k "$KPIMG64" -s testkey123 -o patched.bzImage
echo "EXIT=$?"
ls -la patched.bzImage 2>/dev/null

echo
echo "===== (b) list info on patched ====="
"$KPTOOLS" -l -i patched.bzImage
echo "EXIT=$?"

echo
echo "===== (c) unpatch ====="
"$KPTOOLS" -u -i patched.bzImage -o unpatched.bzImage
echo "EXIT=$?"
ls -la unpatched.bzImage 2>/dev/null

echo
echo "===== (d) byte-compare unpatched vs original (M9 roundtrip) ====="
cmp "$KERNEL" unpatched.bzImage
echo "CMP_EXIT=$?"
sha256sum "$KERNEL" unpatched.bzImage

echo
echo "===== (e) patch with extras (KPM) ====="
# no prebuilt hello.kpm in tree; check for one, else synthesize a minimal one if possible
find "/mnt/c/Users/user/Desktop/apatch/APATCH PORT" -name "*.kpm" 2>/dev/null | head
if [ -f "/mnt/c/Users/user/Desktop/apatch/APATCH PORT/KernelPatch/kpms/demo-hello/hello.kpm" ]; then
  KPM="/mnt/c/Users/user/Desktop/apatch/APATCH PORT/KernelPatch/kpms/demo-hello/hello.kpm"
else
  KPM=""
fi
if [ -n "$KPM" ]; then
  "$KPTOOLS" -p -i "$KERNEL" -k "$KPIMG64" -s testkey123 -M "$KPM" -T kpm -V EXTRA_EVENT_PRE_KERNEL_INIT -o patched_kpm.bzImage
  echo "EXIT=$?"
  ls -la patched_kpm.bzImage 2>/dev/null
  "$KPTOOLS" -l -i patched_kpm.bzImage
  echo "LIST_EXIT=$?"
else
  echo "NO_KPM_FOUND: no prebuilt .kpm in tree; trying to locate any KPM payload"
  find "/mnt/c/Users/user/Desktop/apatch/APATCH PORT" -iname "*hello*" 2>/dev/null | head
fi

echo
echo "===== (f) re-patch already-patched image (idempotency) ====="
"$KPTOOLS" -p -i patched.bzImage -k "$KPIMG64" -s testkey123 -o repatch.bzImage
echo "EXIT=$?"
ls -la repatch.bzImage 2>/dev/null
"$KPTOOLS" -l -i patched.bzImage
echo "LIST_EXIT=$?"

echo
echo "===== (g) patch 64-bit kernel with 32-bit payload (must be rejected) ====="
"$KPTOOLS" -p -i "$KERNEL" -k "$KPIMG32" -s testkey123 -o patched_32.bzImage
echo "EXIT=$?"
ls -la patched_32.bzImage 2>/dev/null

echo
echo "===== done ====="
