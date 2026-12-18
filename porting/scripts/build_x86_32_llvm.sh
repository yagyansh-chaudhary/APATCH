#!/usr/bin/env bash
# Build the experimental 32-bit x86 payload with MSYS2 + Windows LLVM.
set -euo pipefail
export PATH="/usr/bin:/bin:$PATH"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
KERNEL_DIR="$REPO_ROOT/KernelPatch/kernel"
REPORT="$REPO_ROOT/porting/reports/x86_32_llvm_build.log"

export PATH="/c/Program Files/LLVM/bin:$PATH"
chmod +x "$SCRIPT_DIR/clang-x86_64.sh"
cd "$KERNEL_DIR"
rm -f kpimg-x86_32.elf kpimg-x86_32

make x86_32 \
    X86_32_CC="$SCRIPT_DIR/clang-x86_64.sh" \
    X86_32_LD=ld.lld \
    X86_32_OBJCOPY=objcopy 2>&1 | tee "$REPORT"
