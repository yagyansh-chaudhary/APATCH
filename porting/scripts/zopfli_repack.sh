#!/bin/bash
# Force zopfli compression for the current payload: hide libdeflate, rebuild
# kptools, re-patch the WSL2 kernel with the SAME stage payload, and stage it.
set -e
B="/mnt/c/Users/user/Desktop/APATCH PORT/porting/build"
KPT_SRC=/home/a/build/KernelPatch/tools
STAGE_PAYLOAD="$B/kpimg-x86"

# hide libdeflate so the chain falls through to zopfli
if [ -f /usr/bin/libdeflate-gzip ]; then
    mv /usr/bin/libdeflate-gzip /usr/bin/libdeflate-gzip.hidden
    echo "libdeflate-gzip hidden"
fi

cp -f "/mnt/c/Users/user/Desktop/APATCH PORT/KernelPatch/tools/x86_64.c" $KPT_SRC/
cd $KPT_SRC
make -j8 2>&1 | grep -E "error:" && { echo "KPTOOLS BUILD FAILED"; exit 1; }
cp -f kptools "$B/kptools-linux-x86_64"
echo "kptools rebuilt"

echo "=== re-patching with zopfli (this can take a few minutes) ==="
time "$B/kptools-linux-x86_64" -p -i "$B/wsl-kernel.bzImage" -k "$STAGE_PAYLOAD" -s "port-superkey-1158" \
    -o "$B/wsl-kernel.patched.bzImage" 2>&1 | grep -E "compressed|repacked|patch done|error"
ls -la "$B/wsl-kernel.patched.bzImage"
echo "STAGED ZOPFLI BUILD FOR BOOT TEST"
