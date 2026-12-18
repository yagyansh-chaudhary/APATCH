#!/usr/bin/env bash
# Build the x86_64 payload on Windows with MSYS2 + the LLVM Windows installer.
set -euo pipefail
export PATH="/usr/bin:/bin:$PATH"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
KERNEL_DIR="$REPO_ROOT/KernelPatch/kernel"
REPORT="$REPO_ROOT/porting/reports/x86_kp_symbol_relocation_build.log"

export PATH="/c/Program Files/LLVM/bin:$PATH"
chmod +x "$SCRIPT_DIR/clang-x86_64.sh"
cd "$KERNEL_DIR"

# The linker owns the validation below; force that step even if a previous run
# linked successfully but failed during post-link inspection.
rm -f kpimg-x86.elf kpimg-x86

make x86 \
    X86_CC="$SCRIPT_DIR/clang-x86_64.sh" \
    X86_LD=ld.lld \
    X86_OBJCOPY=objcopy \
    X86_NM=nm \
    X86_OBJDUMP=objdump \
    X86_READELF=readelf 2>&1 | tee "$REPORT"
