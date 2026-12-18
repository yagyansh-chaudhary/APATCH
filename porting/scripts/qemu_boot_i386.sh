#!/usr/bin/env bash
# Boot an i386 (32-bit) x86 bzImage under qemu-system-i386 and capture serial output.
#
# Usage:
#   qemu_boot_i386.sh <bzImage> <logfile> [timeout_secs]
#
# Example:
#   ./qemu_boot_i386.sh ../build/hostkernel/i386-kernel.bzImage ../build/qemu-logs/stock-i386.log 90
#
# Exits 0 if the kernel log contains "Linux version" (stock boot reached), 1 otherwise.

set -u

IMG="${1:?usage: qemu_boot_i386.sh <bzImage> <logfile> [timeout_secs]}"
LOG="${2:?usage: qemu_boot_i386.sh <bzImage> <logfile> [timeout_secs]}"
TMO="${3:-90}"

[ -f "$IMG" ] || { echo "error: kernel image not found: $IMG" >&2; exit 2; }
mkdir -p "$(dirname "$LOG")"

echo "[qemu-i386] image : $IMG"
echo "[qemu-i386] log   : $LOG"
echo "[qemu-i386] timeout: ${TMO}s"

timeout --foreground "${TMO}s" qemu-system-i386 \
    -M pc \
    -m 1024 \
    -kernel "$IMG" \
    -append "console=ttyS0,115200 earlyprintk=serial,ttyS0,115200 loglevel=7 panic=-1" \
    -serial file:"$LOG" \
    -display none \
    -no-reboot \
    -net none \
    -no-shutdown
rc=$?

echo "[qemu-i386] qemu exit code: $rc (124 = timeout reached)"

if [ -s "$LOG" ]; then
    echo "[qemu-i386] first log lines:"
    head -n 15 "$LOG" | sed 's/^/    | /'
else
    echo "[qemu-i386] log is empty"
fi

if grep -q "Linux version" "$LOG" 2>/dev/null; then
    echo "[qemu-i386] RESULT: BOOT OK (kernel banner seen)"
    exit 0
else
    echo "[qemu-i386] RESULT: no kernel banner in log"
    exit 1
fi
