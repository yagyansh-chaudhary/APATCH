# Native i386 Stage-1 Module Status

**Date:** 2026-12-18
**Status:** implementation checkpoint, **not integrated/runtime-verified**

## Returned module implementations

### Bootstrap

- ELF32 static PIE with assembly-only pre-C `R_386_RELATIVE` processing.
- Raw BSS included through `_kp_end`; linker/build gates for entry, relocation coverage, undefined symbols and TEXTREL.
- Corrected flat/blob VA math, predata/symbol initialization, region/extra extents, word-size and SHA issues.
- Isolated result: 932 relative relocations, 207 exported records rebased in an alternate-base data simulation, raw size 807008 bytes. This was not a boot test.

### Injector

- Removed the out-of-bounds second runtime-sized copy.
- Hardened extras, interior-preset discovery, list/unpatch, arithmetic and original segment restoration.
- Strict GCC/Clang compile and ASan/UBSan synthetic roundtrip passed.
- Real Debian placement remains blocked: its gap is only 0x16b4 bytes versus an approximately 0xc5ecc-byte minimum runtime extent.

### Hook engine

- Added an i386-specific byte-array `hook_t`, conservative instruction decoder/relocation, inline/fp chains and generated position-independent transit stubs.
- Added real hotpatch writes and corrected longjmp EAX return behavior.
- Freestanding host tests passed in PIC and non-PIC modes, including high-address trampoline tests and layout checks.
- SMP text poking remains non-atomic and must be limited to quiesced/early-boot contexts. Generic regparm(3) forwarding and EDX:EAX returns are not complete.

### Syscall / supercall / userspace ABI

- Native i386 `ia32_sys_call(regs,nr)` dispatch plus fallback, initialized pt_regs, real hook lifecycle and authenticated commands.
- Regenerated mainline i386 syscall definitions/name metadata while preserving x86_64 branches.
- Synchronized low-32-bit `(0x1158<<16)|cmd` userspace protocol in C/C++/Rust; x86_64 packing remains unchanged.
- Targeted compile/static checks passed. Rust compilation remains pending in this environment.

### i386 test harness

- Added `porting/tests/init_x86_32_kpm_su_test.c` and `porting/scripts/build_qemu_i386_test_initramfs.sh`.
- Freestanding int80 test supports stock-negative and patched-positive paths, SU uid/euid and runtime KPM count/argument checks.
- Static/archive checks passed. QEMU has not yet been run with this new initramfs.

## Integration blockers to close next

1. Standardize `_kp_*` extent widths between `include/common.h` and i386 definitions to avoid overreads/writes.
2. Replace `if (x86_pcpu_current_off)` sentinel logic with an explicit resolved flag; zero can be a valid offset.
3. Remove duplicate i386 kallsyms analysis/fill in `tools/patch.c` and fix its unpatch architecture probe for interior presets.
4. Repair i386 kallsyms marker/fallback handling for Debian `CONFIG_KALLSYMS_ALL=n`.
5. Add a proven-safe large-payload placement and codec-preserving XZ repack for Debian; do not emit gzip for the stock XZ-only kernel.
6. ~~Finish KPM module/relocation integration~~ KPM implementation returned with 19 focused relocation checks and is included in the integrated build.
7. Continue independent cross-module review and stage-2 Debian kallsyms/codec/placement, current/cred and SU-lifecycle work.

## Integration update

- Standardized `_kp_*` declarations to `uint32_t` only under `CONFIG_X86_32`; other architectures retain `uint64_t`.
- Added an explicit current-resolution flag in both i386 current headers and the runtime; zero is no longer the unresolved sentinel.
- Removed duplicate i386 kallsyms mutation in `tools/patch.c` and replaced the wrong unpatch probe with validated i386 removal.
- Clean integrated rebuild: **671 R_386_RELATIVE**, no undefined symbols/TEXTREL, raw `_kp_end=811520`.
- `kptools -l -k kpimg-x86_32` recognizes `arch=x86_32` with the corrected serialized preset.
- Final demo KPM builds with only `R_386_32` and `R_386_PC32`; metadata reports version 1.0.0.
- x86_64 clean rebuild and 538/538 relocation regression pass.
- Fresh Bliss run with final shared code and final demo KPM passes HELLO/SU/runtime KPM (`bliss-zenith-v6-shared-regression.log`).
- New freestanding i386 stock harness reports `I386_KPTEST: STOCK_NEGATIVE_HELLO_OK` and powers down cleanly.

No native patched i386 boot, HELLO, SU or KPM result is claimed by this checkpoint.
