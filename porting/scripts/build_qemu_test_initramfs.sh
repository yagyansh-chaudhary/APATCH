#!/usr/bin/env bash
# Build a freestanding static /init plus the demo KPM into a QEMU initramfs.
set -euo pipefail
export PATH="/usr/bin:/bin:$PATH"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
OUT="${1:-$REPO_ROOT/porting/build/hosttest/initramfs-kpm-su.cpio.gz}"
WORK="$(mktemp -d /tmp/apatch-initramfs.XXXXXX)"
trap 'rm -rf "$WORK"' EXIT

mkdir -p "$WORK/root"/{dev,proc,sys,tmp,etc,root,usr,bin,sbin}
"$SCRIPT_DIR/clang-x86_64.sh" \
    -O2 -ffreestanding -fno-builtin -fno-stack-protector \
    -fno-pie -mno-red-zone -nostdlib -static -Wl,-no-pie \
    -Wl,--build-id=none -Wl,-e,_start \
    -o "$WORK/root/init" "$REPO_ROOT/porting/tests/init_kpm_su_test.c"
chmod 0755 "$WORK/root/init"

if nm -u "$WORK/root/init" | grep -q .; then
    echo "ERROR: freestanding init has undefined symbols" >&2
    nm -u "$WORK/root/init" >&2
    exit 1
fi
if readelf -lW "$WORK/root/init" | grep -q INTERP; then
    echo "ERROR: init unexpectedly requires a dynamic interpreter" >&2
    exit 1
fi

cp "$REPO_ROOT/KernelPatch/kpms/demo-hello/hello.x86_64.kpm" "$WORK/root/hello.kpm"
mkdir -p "$(dirname "$OUT")"
python -I "$REPO_ROOT/porting/scripts/pack_newc_initramfs.py" "$WORK/root" "$OUT"

echo "built $OUT ($(stat -c%s "$OUT") bytes)"
file "$WORK/root/init"
