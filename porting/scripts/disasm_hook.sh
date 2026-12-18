#!/bin/bash
# Disassemble x86_hook_mem_init in the current kpimg ELF and the section map
cd /home/a/build/KernelPatch/kernel

make clean >/dev/null 2>&1 || true
make x86 X86_PATCH_STAGE=3 X86_PATCH_SUB=2 >/dev/null 2>&1

echo "=== section map ==="
objdump -h kpimg-x86.elf | head -25

echo ""
echo "=== nm for hook fns ==="
nm kpimg-x86.elf | grep -E "x86_hook_mem_init|x86_write_text|hook_prepare|hook\>|_transit4"

echo ""
HOOK_ADDR=$(nm kpimg-x86.elf | grep " T x86_hook_mem_init" | cut -d" " -f1)
echo "x86_hook_mem_init at 0x$HOOK_ADDR"
START=$(printf '0x%x' $((0x$HOOK_ADDR - 16)))
END=$(printf '0x%x' $((0x$HOOK_ADDR + 64)))
echo "=== disasm x86_hook_mem_init ==="
objdump -d kpimg-x86.elf --start-address=$START --stop-address=$END
