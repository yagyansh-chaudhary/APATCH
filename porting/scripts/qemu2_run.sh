#!/usr/bin/env bash
# qemu2_run.sh — qemu boot variants for rtB-fit.bzImage vs controls.
# Kernel images are passed ONLY as file arguments to qemu -kernel; never executed directly.
# All output written under porting/build/boottest/.
set -u

BT="/mnt/c/Users/user/Desktop/apatch/APATCH PORT/porting/build/boottest"
RTBFIT="$BT/rtB-fit.bzImage"
RTAFIX="$BT/rtA-fixed.bzImage"
STOCK="$BT/wsl2-kernel.bzImage"

APPEND="console=ttyS0,115200 earlyprintk=serial,ttyS0,115200 loglevel=7"

run() { # name kernel extra_qemu_args...
  local name="$1" kernel="$2"; shift 2
  echo "=== running $name (kernel=$(basename "$kernel")) args: $*"
  timeout 60 qemu-system-x86_64 -m 2048 -kernel "$kernel" -append "$APPEND" \
    -display none -serial "file:$BT/qemu2_${name}.txt" -no-reboot "$@" \
    >/dev/null 2>&1
  echo "rc=$? size=$(stat -c%s "$BT/qemu2_${name}.txt" 2>/dev/null)"
}

# (a) default machine (q35), serial to file
run a "$RTBFIT"

# (b) i440fx machine
run b "$RTBFIT" -machine pc

# (c) KVM if usable, else qemu64 — /dev/kvm checked beforehand by caller
if [ -w /dev/kvm ]; then
  run c "$RTBFIT" -cpu host -enable-kvm
else
  run c "$RTBFIT" -cpu qemu64
fi

# (d) stock control, same flags as (a)
run stock "$STOCK"

# (3) old rtA-fixed control under (a) flags
run rtA "$RTAFIX"

# (2) qemu exception/reset log for rtB-fit under (a) flags, shorter window
timeout 30 qemu-system-x86_64 -m 2048 -kernel "$RTBFIT" -append "$APPEND" \
  -display none -serial "file:$BT/qemu2_d_console.txt" -no-reboot \
  -d int,cpu_reset -D "$BT/qemu2_d.log" >/dev/null 2>&1
echo "rc_d=$? logsize=$(stat -c%s "$BT/qemu2_d.log" 2>/dev/null) consolesize=$(stat -c%s "$BT/qemu2_d_console.txt" 2>/dev/null)"

echo "=== all done"
ls -la "$BT"/qemu2_*.txt "$BT"/qemu2_d.log 2>/dev/null
