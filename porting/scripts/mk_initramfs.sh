#!/usr/bin/env bash
# mk_initramfs.sh - build a minimal static-init initramfs (cpio.gz) for the
# QEMU boot-test harness.
#
# Usage:
#   mk_initramfs.sh [output.cpio.gz] [init.c]
#
# Defaults:
#   output : <repo>/build/hosttest/initramfs.cpio.gz
#   init.c : <script-dir>/init.c
#
# Produces a newc-format cpio archive, gzipped, containing:
#   /init      (gcc -static build of init.c)
#   /dev /proc /sys /tmp /etc /root /usr /bin /sbin (empty mount points)
# The kernel unpacks it into rootfs and runs /init as PID 1.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"

OUT="${1:-$REPO_DIR/build/hosttest/initramfs.cpio.gz}"
INIT_C="${2:-$SCRIPT_DIR/init.c}"

[ -r "$INIT_C" ] || { echo "ERROR: init source not readable: $INIT_C" >&2; exit 2; }

WORK="$(mktemp -d /tmp/mk_initramfs.XXXXXX)"
trap 'rm -rf "$WORK"' EXIT

mkdir -p "$WORK/root"/{dev,proc,sys,tmp,etc,root,usr,bin,sbin}

# Compile the static /init. -static keeps it self-contained (no libc.so in
# the initramfs needed).
gcc -static -O2 -Wall -o "$WORK/root/init" "$INIT_C"
chmod 0755 "$WORK/root/init"

# Sanity: must be static (no interpreter), or the kernel cannot exec it
# without a dynamic loader in the initramfs.
if ! file "$WORK/root/init" | grep -q "statically linked"; then
    echo "ERROR: /init is not statically linked; refusing to package" >&2
    exit 1
fi

mkdir -p "$(dirname "$OUT")"
( cd "$WORK/root" && find . -print0 \
    | cpio --null -o -H newc --quiet | gzip -9 ) > "$OUT"

echo "built $OUT ($(stat -c%s "$OUT") bytes, init $(stat -c%s "$WORK/root/init") bytes static)"
