#!/usr/bin/env bash
# qemu_boot.sh - reusable, safe QEMU boot-test harness for x86_64 bzImages.
#
# Boots a kernel image under QEMU with a serial console captured to a log
# file, never touching the host system, /boot, or WSL. The kernel is only
# ever READ from the path given as an argument (passed to qemu -kernel).
#
# Usage:
#   qemu_boot.sh <bzImage> <output-log> [timeout-secs] [extra-cmdline...]
#   qemu_boot.sh <bzImage> <output-log> -initrd <initramfs.cpio.gz> [timeout-secs] [extra...]
#
# Examples:
#   qemu_boot.sh build/hostkernel/host-kernel.bzImage build/hosttest/qemu_stock.log
#   qemu_boot.sh my-kernel.bzImage out.log -initrd build/hosttest/initramfs.cpio.gz 90 nokaslr
#
# Behaviour:
#   - 2048 MiB RAM, 2 vCPUs, q35 machine, no network, no display, no reboot.
#   - Serial console (ttyS0, 115200) is written to <output-log>.
#   - Uses KVM (-enable-kvm) when /dev/kvm is usable; on failure falls back
#     to pure TCG. Never requires KVM.
#   - Kernel cmdline: console=ttyS0,115200 earlyprintk=serial,ttyS0,115200
#     loglevel=7 panic=-1  (plus any extra args; "nokaslr" is only added if
#     explicitly passed as an extra argument).
#   - Hard timeout via `timeout` (default 90s); QEMU is killed on expiry.
#   - After the run, prints whether the log contains "Linux version" and any
#     "KP x86" lines (KernelPatch x86 port markers).
#   - Exit code 0 if "Linux version" was seen in the log, else 1.
#
# Environment overrides:
#   QEMU_BIN     qemu binary (default qemu-system-x86_64)
#   QEMU_TIMEOUT default timeout seconds (default 90)

set -u

QEMU_BIN="${QEMU_BIN:-qemu-system-x86_64}"
DEFAULT_TIMEOUT="${QEMU_TIMEOUT:-90}"

usage() {
    sed -n '2,30p' "$0" | sed 's/^# \{0,1\}//'
    exit 2
}

[ $# -ge 2 ] || usage

KERNEL="$1"; shift
LOG="$1"; shift

INITRD=""
TIMEOUT_SECS="$DEFAULT_TIMEOUT"
EXTRA_ARGS=()

# Optional -initrd <path>
if [ "${1:-}" = "-initrd" ]; then
    [ $# -ge 2 ] || { echo "ERROR: -initrd requires a path" >&2; exit 2; }
    INITRD="$2"; shift 2
fi

# Optional positional timeout (integer seconds)
if [ $# -ge 1 ] && [[ "$1" =~ ^[0-9]+$ ]]; then
    TIMEOUT_SECS="$1"; shift
fi

# Everything left is appended to the kernel cmdline (e.g. nokaslr)
EXTRA_ARGS=("$@")

[ -r "$KERNEL" ] || { echo "ERROR: kernel image not readable: $KERNEL" >&2; exit 2; }
[ -n "$LOG" ] || { echo "ERROR: empty log path" >&2; exit 2; }
if [ -n "$INITRD" ] && [ ! -r "$INITRD" ]; then
    echo "ERROR: initramfs not readable: $INITRD" >&2; exit 2
fi

LOG_DIR="$(dirname "$LOG")"
mkdir -p "$LOG_DIR"
: > "$LOG"   # truncate/create log before QEMU starts

CMDLINE="console=ttyS0,115200 earlyprintk=serial,ttyS0,115200 loglevel=7 panic=-1"
if [ ${#EXTRA_ARGS[@]} -gt 0 ]; then
    for a in "${EXTRA_ARGS[@]}"; do CMDLINE="$CMDLINE $a"; done
fi

# --- pick acceleration: try KVM first, fall back to TCG -------------------
# Probe: QEMU initialises the accelerator before it daemonizes, so a zero
# exit from this short-lived probe means KVM really works.
ACCEL_ARGS=()
ACCEL_USED="tcg"
PROBE_PID="/tmp/.qemu_boot_probe_$$"
if [ -e /dev/kvm ] && [ -r /dev/kvm ] && [ -w /dev/kvm ]; then
    if "$QEMU_BIN" -enable-kvm -machine none -nodefaults -display none \
         -serial none -monitor none -parallel none -S \
         -daemonize -pidfile "$PROBE_PID" 2>/dev/null; then
        [ -f "$PROBE_PID" ] && kill "$(cat "$PROBE_PID")" 2>/dev/null
        rm -f "$PROBE_PID"
        ACCEL_ARGS=(-enable-kvm)
        ACCEL_USED="kvm"
    else
        rm -f "$PROBE_PID"
        echo "NOTE: KVM probe failed; falling back to TCG" >&2
    fi
else
    echo "NOTE: /dev/kvm not usable; using TCG" >&2
fi

INITRD_ARGS=()
if [ -n "$INITRD" ]; then
    INITRD_ARGS=(-initrd "$INITRD")
fi

echo "== qemu_boot.sh =="
echo "  kernel   : $KERNEL"
echo "  log      : $LOG"
echo "  initrd   : ${INITRD:-<none>}"
echo "  accel    : $ACCEL_USED"
echo "  timeout  : ${TIMEOUT_SECS}s"
echo "  cmdline  : $CMDLINE"

# --- run -------------------------------------------------------------------
# -no-reboot + panic=-1: a panic or triple-fault ends the VM instead of
# looping; `timeout` is the hard stop. -serial file: captures the console.
# If the KVM run fails immediately (rc != 0/124), retry once without KVM.
run_qemu() {
    timeout --signal=KILL "${TIMEOUT_SECS}" \
        "$QEMU_BIN" \
            -m 2048 -smp 2 -machine q35 \
            "$@" \
            -kernel "$KERNEL" \
            "${INITRD_ARGS[@]}" \
            -append "$CMDLINE" \
            -serial "file:$LOG" \
            -display none -no-reboot -net none \
        >/dev/null 2>&1
}

RC=0
if [ ${#ACCEL_ARGS[@]} -gt 0 ]; then
    run_qemu "${ACCEL_ARGS[@]}"
    RC=$?
    if [ "$RC" -ne 0 ] && [ "$RC" -ne 124 ] && [ "$RC" -ne 137 ]; then
        echo "NOTE: KVM run failed (rc=$RC); retrying with TCG" >&2
        ACCEL_USED="tcg (after KVM failure)"
        run_qemu
        RC=$?
    fi
else
    run_qemu
    RC=$?
fi
echo "  qemu rc  : $RC (124/137 = hit timeout)"

# --- analyse the log -------------------------------------------------------
if grep -q "Linux version" "$LOG"; then
    BOOTED=1
else
    BOOTED=0
fi

echo "-- 'Linux version' in log: $([ $BOOTED -eq 1 ] && echo YES || echo NO)"
if [ $BOOTED -eq 1 ]; then
    grep -m1 "Linux version" "$LOG" | sed 's/^/   /'
fi
echo "-- 'KP x86' lines in log:"
if grep -q "KP x86" "$LOG"; then
    grep "KP x86" "$LOG" | head -20 | sed 's/^/   /'
else
    echo "   (none)"
fi

if [ $BOOTED -eq 1 ]; then
    exit 0
else
    exit 1
fi
