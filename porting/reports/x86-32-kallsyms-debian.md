# Debian i386 Kallsyms Fix Verification

**Date:** 2026-12-18
**Source:** `KernelPatch/tools/kallsym.c`

## Independent isolated build

A clean worktree at the current checkpoint plus only the new `kallsym.c` was used so the concurrent codec edit could not affect the result. The generated `tools/preset.h` mirror was supplied from `kernel/include/preset.h`.

## Results

| Target | Symbols | `start_kernel` | `kallsyms_lookup_name` | `__fentry__` |
|---|---:|---:|---:|---:|
| Debian 6.1.0-50-686-pae | 45,515 (`0xb1cb`) | `0x00da4a13` | `0x00130b70` | `0x0005f740` |
| Debian 6.1.0-50-686 | 45,166 (`0xb06e`) | `0x00d869c1` | `0x00125810` | `0x000596e0` |

Both use `relative_base=0xc1000000` and complete `kptools -d` successfully. The implementation validates complete names/marker tables, skips false candidates with bounded reads, handles alignment padding, and adds a guarded no-ALL relative-offset locator with disassembly anchors. Other encodings retain legacy fallback behavior.

Bliss Zenith x86_64 regression also passes through the pre-existing absolute-percpu path with 195,489 (`0x2fda1`) symbols and `start_kernel=0x026dbab0`.

Full fresh logs on the original machine:

- `apatch-validation/logs/debian-pae-kallsyms-stage2.log`
- `apatch-validation/logs/debian-nonpae-kallsyms-stage2.log`
- `apatch-validation/logs/bliss-kallsyms-stage2-regression.log`

No patched image or patched-i386 runtime result is claimed by this host-analysis fix.
