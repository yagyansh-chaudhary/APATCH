#!/bin/bash
# Reproduce the kallsyms blocker on the WSL bzImage (untrusted input, path-as-arg only).
set -x
B="/mnt/c/Users/user/Desktop/apatch/APATCH PORT"
KP="$B/KernelPatch/tools/build-x86port/kptools"
export LD_LIBRARY_PATH=/tmp/kpdebs/root/usr/lib/x86_64-linux-gnu:/tmp/kpdebs/zstd-dev-root/usr/lib/x86_64-linux-gnu:/tmp/kpdebs/zlib-dev-root/usr/lib/x86_64-linux-gnu
cd /tmp
rm -f /tmp/patched.bzImage
"$KP" -p -i "$B/porting/build/wsl-kernel.bzImage" -k "$B/porting/build/kpimg-x86" -s testkey123 -o /tmp/patched.bzImage
echo "EXIT=$?"
ls -la /tmp/patched.bzImage 2>/dev/null
