#!/bin/bash
# Inspect start_kernel prologue bytes + ikconfig of the WSL2 kernel
B="/mnt/c/Users/user/Desktop/APATCH PORT/porting/build"
KPT="$B/kptools-linux-x86_64"

echo "=== flat image start_kernel prologue (offset 0x022afb00, from T3 log) ==="
xxd -s $((0x022afb00)) -l 32 "$B/wsl-kernel.flat"

echo ""
echo "=== ikconfig dump (if CONFIG_IKCONFIG) ==="
"$KPT" -f -i "$B/wsl-kernel.flat" 2>&1 | grep -i -E "FTRACE|FUNCTION_|KPROBE|KALLSYMS|RETPOLINE|CFI|X86_KERNEL_IBT|CC_HAS" | head -30
echo ""
echo "=== total ikconfig lines ==="
"$KPT" -f -i "$B/wsl-kernel.flat" 2>&1 | wc -l
