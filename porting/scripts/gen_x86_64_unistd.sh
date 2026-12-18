#!/bin/bash
# Generate kernel/linux/include/uapi/asm-x86_64/unistd.h from the
# authoritative arch/x86/entry/syscalls/syscall_64.tbl (torvalds master).
set -e
OUT="/mnt/c/Users/user/Desktop/APATCH PORT/KernelPatch/kernel/linux/include/uapi/asm-x86_64/unistd.h"
mkdir -p "$(dirname "$OUT")"
curl -fsSL https://raw.githubusercontent.com/torvalds/linux/master/arch/x86/entry/syscalls/syscall_64.tbl -o /tmp/syscall_64.tbl

{
  echo '/* SPDX-License-Identifier: GPL-2.0-or-later */'
  echo '/* x86_64 syscall numbers for the KernelPatch payload.'
  echo ' * GENERATED from arch/x86/entry/syscalls/syscall_64.tbl (torvalds master);'
  echo ' * keep in sync when the kernel grows new entries. */'
  echo '#ifndef __ASM_X86_64_UNISTD_UAPI_H'
  echo '#define __ASM_X86_64_UNISTD_UAPI_H'
  echo ''
  echo '#define __NR_syscall_max 512'
  echo ''
  awk '
    /^[[:space:]]*#/ { next }
    NF >= 4 && $2 != "x32" {
      printf "#define __NR_%s %s\n", $3, $1
    }
  ' /tmp/syscall_64.tbl
  echo ''
  echo '#endif'
} > "$OUT"
echo "written: $OUT"
grep -c '^#define __NR_' "$OUT"
grep -E '__NR_(execve|truncate|openat|faccessat|execveat) ' "$OUT"
