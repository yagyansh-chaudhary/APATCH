# APatch x86/x86_64 Port — Resumable Progress

**Last updated:** 2026-12-18 (fresh Linux validation session)
**Checkpoint branch:** `port/x86-x86_64`
**Public backup:** https://github.com/yagyansh-chaudhary/APATCH
**Workspace on the test machine:** `/home/yash/Downloads/APATCH`

> Read this file and `porting/CURRENT_STATUS.md` together. This file is updated at checkpoints. A commit can contain work in progress; never infer runtime success from a commit alone. No credentials, sudo passwords, GitHub tokens, private signing keys, or production secrets belong in this repository.

## 1. Current objective

1. **CORE QEMU COMPLETE:** supplied Bliss OS 6.9.9-zenith x86_64 kernel passes APatch HELLO, SU, runtime/embedded KPM, KASLR/SMP2, and byte-identical unpatch with stock negative controls. Full Android/physical-device flows remain open.
2. Complete genuine native 32-bit x86 runtime support and validate it on official Debian i686 PAE and non-PAE kernels.
3. Keep manager x86 packaging disabled until the native i386 runtime passes. Do not turn build-only artifacts into support claims.

## 2. Fresh verified evidence in this session

Full fresh logs and test inputs are outside the repository at `/home/yash/Downloads/apatch-validation/` on the original machine.

| Check | Result |
|---|---|
| Supplied Bliss input identity | SHA-256 `400065f7a331d111e3928bd00a195a8f5420b73ec630045aab5532c1e3a0415c` |
| Bliss stock with default QEMU `qemu64` | FAIL before patching: invalid `popcnt` in `create_boot_cache`; use `-cpu max` |
| Bliss stock with `-cpu max` | PASS to `/init`, clean power-down; repeated KASLR boots and SMP2 also pass |
| Bliss stock + full APatch initramfs | PASS negative control: `KPTEST: HELLO FAIL`, hello `0xfffffffffffffffe` (`ENOENT`) |
| Bliss unmodified repack + full initramfs | PASS negative control with identical stock behavior; repeated KASLR boots pass |
| Official Debian 6.1.0-50 i686 PAE stock | PASS to `/init`, `I386_STOCK_BOOT_OK`, clean power-down |
| Official Debian 6.1.0-50 i686 non-PAE stock | PASS: `I386_KPTEST: STOCK_NEGATIVE_HELLO_OK`, clean power-down |
| Dual-arch userspace supercall ABI | PASS: x86_64 `0xd0911581000`; i386 `0x11581000` |
| Native kptools system-zstd build | PASS |
| Native kptools vendored-zstd build | PASS |
| Fresh x86_64 payload relocation test | PASS: entry 0, 538/538 relative relocations, no TEXTREL, raw BSS included |
| **Patched Bliss v6 + full APatch initramfs** | **PASS: HELLO `0x11581158`, SU uid/euid 1234, runtime KPM count 1 with `qemu-ok`, clean power-down** |
| Freestanding x86_64 HELLO/SU/KPM test initramfs | Built successfully; stock negative control verified |

Important evidence files on the original machine:

- `apatch-validation/SESSION_STATUS.md`
- `apatch-validation/logs/bliss-zenith-stock-cpu-max-boot.log`
- `apatch-validation/logs/bliss-stock-full-harness-negative-control.log`
- `apatch-validation/logs/bliss-repacked-stock-full-harness.log`
- `apatch-validation/logs/verify-x86-64-relocations.log`
- `apatch-validation/logs/debian-i386-stock-boot.log`
- `apatch-validation/scripts/run_qemu_case.sh`
- **In repo:** `porting/reports/bliss-zenith-v6-kpm-su.log`
- **In repo:** `porting/reports/bliss-zenith-v6-static-validation.log`
- **In repo:** `porting/reports/bliss-zenith-v6-patch.log`
- **In repo:** `porting/reports/bliss-zenith-v3-gdb-source-overwrite.log`
- **In repo:** `porting/reports/bliss-zenith-v6-acceptance.md` (full core test matrix)

## 3. Source fixes already made

- `KernelPatch/tools/CMakeLists.txt`: support MSYS and Debian/Ubuntu zstd target names while retaining the vendored fallback; both build modes passed.
- `KernelPatch/tools/x86_64.c`: removed a write to nonexistent/unused `orig_flat_size`.
- Restored missing `KernelPatch/kernel/kpimg-x86.lds` and `kpimg-x86_32.lds` (the latter is now being modified by the bootstrap module).
- Fresh GCC x86_64 payload is 714848 bytes and passes `porting/tests/verify_x86_relocations.py` (538/538). Historical LLVM report used 539/539 and 720632 bytes; this is a new baseline, not the old binary.
- `KernelPatch/kernel/include/stdint.h`: `int64_t`/`uint64_t` and intmax types now use `long long`; this fixes the i386 serialized-preset truncation.
- `KernelPatch/kernel/include/preset.h`: added compile-time assertions for 64-bit types and serialized sizes (`setup_preset_t=0x548`, `preset_t=0x588`). Freestanding compile checks pass for both m64 and m32.
- `KernelPatch/tools/kpm.c`: bounded `.kpm.info` scan now checks offset zero before advancing; rebuilt i386 KPM listing correctly reports `version=1.0.0`.
- `KernelPatch/tools/x86_64.c` and `x86_64.h`: added an overlap-safe, trailer-inserted last `PT_LOAD` fallback, versioned geometry metadata in fixed `additional[]`, output-aware reservation math, and linked boot `input_len/output_len` updates. Existing hole/extension paths remain separate.
- `KernelPatch/kernel/x86/patch.c`: added a low-level `change_page_attr_set_clr` split guard so Bliss `mark_rodata_ro` cannot NX the live payload before hook transits execute.
- `porting/scripts/`: added native QEMU runner, initramfs builder, bzImage ELF extractor, and independent new-load/copy-order validator.

## 4. Bliss implementation and first full runtime PASS

**Verified winning artifact:** `bliss-zenith-patched-v6.bzImage` (original machine only), with full log `porting/reports/bliss-zenith-v6-kpm-su.log`.

Required markers observed in one KASLR-enabled run:

```text
KP KP x86: applied 538 relocations
KP KP x86: patch done: 0
Linux version 6.9.9-zenith
KPTEST: hello=0x0000000011581158
KPTEST: HELLO OK
KPTEST: su=0x0000000000000000 uid=1234 euid=1234
KPTEST: SU OK
hello init, event: load-file, args: qemu-ok
KPTEST: KPM LOAD OK
KPTEST: DONE
reboot: Power down
```

The final placement is a sixth, last-copied, fully aligned `PT_LOAD` at old `VO__end`, with source bytes inserted immediately before the KASLR relocation trailer. The new source is **beyond every legacy decompressor destination**. This matters: an earlier header-padding design looked valid statically, but GDB showed unrelated AVX bytes at the payload because the first legacy LOAD overwrote its source before the last copy (`porting/reports/bliss-zenith-v3-gdb-source-overwrite.log`).

Final invariants:

- Original five PHDRs, section table, and legacy contents remain intact.
- The shifted relocation trailer is byte-identical and contiguous at new EOF.
- No target BSS/BRK is materialized or overwritten; the new destination stays in the stock final 2-MiB mapping.
- `output_len` and `init_size` both cover the enlarged image. The linked suffix `input_len/output_len` pair is updated separately from setup-header fields and the gzip trailer.
- Versioned original geometry fits in fixed `setup.additional[]`; no preset ABI drift.
- Repack uses libdeflate level 12 and keeps the actual stream inside the original slot; protected-mode suffix bytes are otherwise preserved.
- `change_page_attr_set_clr` is split around the payload mapping because Bliss calls it directly from `mark_rodata_ro`, bypassing higher-level `set_memory_nx` guards.

Independent static validation and a model of ordered decompressor `memmove` operations pass in `porting/reports/bliss-zenith-v6-static-validation.log`.

All planned minimal-initramfs Bliss core gates now pass: base HELLO/SU/runtime KPM, embedded `pre-kernel-init` KPM, full KPM control/list/info/missing/unload/reload lifecycle, additional KASLR runs, SMP2, byte-identical patch->unpatch, and restored stock behavior. See `porting/reports/bliss-zenith-v6-acceptance.md`. Full Android OS/recovery/physical-device flows and permission hardening remain separate unverified work.

## 5. Native i386 implementation in flight

All six stage-1 module implementations returned. The clean integrated payload builds with 671 relative relocations, no undefined/TEXTREL, raw `_kp_end=811520`, and correct kptools recognition. Shared-width/current fixes and x86_64/Bliss regressions pass. Stage-2 Debian kallsyms/codec/placement, current/cred, SU lifecycle and final review are in flight. See `porting/reports/x86-32-stage1-module-status.md`. No patched-i386 runtime result is claimed.

- **Bootstrap:** Makefile/linker/entry/runtime/predata; pre-C self-relocation, full raw BSS, predata/symbol init, correct flat-to-VA math and extents.
- **Injector:** `tools/x86_32.c`; remove OOB second copy, repair list/unpatch blob-base-vs-header-offset validation and extras bounds.
- **Hooks:** i386 byte-layout `hook_t`, decoder/relocation, chains and fp hooks, real hotpatch/longjmp behavior.
- **Syscall/supercall:** native i386 pt_regs/argument order, correct syscall metadata, full authenticated commands, low-32-bit `(0x1158<<16)|cmd` wire protocol while preserving x86_64 ABI.
- **KPM:** correct SHT_REL/RELA target section via `sh_info`, R_386_32/PC32/PLT32 and strict unsupported-relocation rejection.
- **Test harness:** freestanding i386 int80 HELLO/SU/KPM init and reproducible build script.

Additional host blockers that still need integration work:

- `tools/patch.c` currently duplicates i386 kallsyms analysis/fill and has the old unpatch offset assumption; coordinate with `tools/x86_32.c` before editing.
- ~~Debian i386 kallsyms fails~~ **FIXED and independently verified:** PAE resolves 45,515 and non-PAE 45,166 symbols, including start_kernel/kallsyms_lookup_name with disassembly anchors. See `porting/reports/x86-32-kallsyms-debian.md`. XZ/BCJ repack and large-payload placement remain open.
- Debian executable LOAD has only a tiny following gap; a safe new/placed segment design is required after kallsyms works. Never use live BSS as a shortcut.
- i386 repack must preserve the source codec or explicitly reject non-gzip until encoders exist; final suffix word and true stream length must be preserved.
- Current/cred, SU/sucompat, task lifecycle, PAE/non-PAE paging, payload preservation and Android-specific SELinux behavior remain separate runtime gates.

## 6. Rebuild and integration sequence

After the active module edits settle:

```bash
cd /home/yash/Downloads/APATCH
make -C KernelPatch/kernel clean
make -C KernelPatch/kernel -j2 x86 \
  X86_CC=gcc X86_LD=ld X86_OBJCOPY=objcopy X86_NM=nm \
  X86_OBJDUMP=objdump X86_READELF=readelf
make -C KernelPatch/kernel -j2 x86_32 \
  X86_32_CC=gcc X86_32_LD=ld X86_32_OBJCOPY=objcopy
python3 -I porting/tests/verify_x86_relocations.py \
  KernelPatch/kernel/kpimg-x86.elf KernelPatch/kernel/kpimg-x86
cmake -S KernelPatch/tools \
  -B /home/yash/Downloads/apatch-validation/artifacts/kptools-system-zstd \
  -G Ninja -DCMAKE_BUILD_TYPE=Release
cmake --build /home/yash/Downloads/apatch-validation/artifacts/kptools-system-zstd --parallel 2
```

Also verify `kptools -l -k KernelPatch/kernel/kpimg-x86_32`, both KPM metadata listings, undefined symbols, relocation types/ranges, raw `_kp_end`, and cross-arch source guards before any patched boot. Run host ASan tests for i386 extras/injection.

## 7. Acceptance gates

- **Bliss:** **PASS** for stock/repacked controls, patched boot, HELLO, SU, runtime and embedded KPM, additional KASLR runs, SMP2, byte-identical unpatch and restored stock behavior.
- **i386:** stock PAE/non-PAE -> correct-codec repack -> patch/list -> patched HELLO -> SU -> runtime and embedded KPM -> unpatch -> KASLR variants. A Linux banner alone is never a pass.
- **Android:** full OS/recovery/apd/flash flows remain unproven even if minimal initramfs tests pass.
- **Release:** no x86 APK ABI gate until runtime acceptance. Existing artifacts remain debug-signed/unsigned and not production-ready.

## 8. Checkpoint policy

Commit and push coherent checkpoints on `port/x86-x86_64`. Update this file after each implementation or test milestone, clearly marking WIP versus verified results. If the session disconnects during module work, inspect the actual files and run the integration sequence rather than assuming an agent finished. Never commit tokens or local validation inputs.
