#!/bin/bash
# Verify __fentry__ is a bare 'ret' in the WSL2 kernel
B="/mnt/c/Users/user/Desktop/APATCH PORT/porting/build"
KPT="$B/kptools-linux-x86_64"

echo "=== __fentry__ symbol ==="
"$KPT" -d -i "$B/wsl-kernel.flat" 2>&1 | grep -i -m 3 "fentry"

FENTRY_OFF=$("$KPT" -d -i "$B/wsl-kernel.flat" 2>&1 | grep -i -m 1 "__fentry__" | grep -oE '0x[0-9a-f]+' | head -1)
echo "__fentry__ flat offset: $FENTRY_OFF"
echo ""
echo "=== __fentry__ first bytes ==="
xxd -s $((FENTRY_OFF)) -l 16 "$B/wsl-kernel.flat"
echo ""
echo "=== disassembly of __fentry__ ==="
objdump -D -b binary -m i386:x86-64 --start-address=$((FENTRY_OFF)) --stop-address=$((FENTRY_OFF+16)) "$B/wsl-kernel.flat" | tail -6
echo ""
echo "=== disassembly of start_kernel prologue ==="
objdump -D -b binary -m i386:x86-64 --start-address=$((0x022afb00)) --stop-address=$((0x022afb20)) "$B/wsl-kernel.flat" | tail -14
