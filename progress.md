# APatch x86/x86_64 Port — Resumable Progress

**Last updated:** 2026-12-18 (fresh Linux validation session)
**Checkpoint branch:** `port/x86-x86_64`
**Public backup:** https://github.com/yagyansh-chaudhary/APATCH
**Workspace on the test machine:** `/home/yash/Downloads/APATCH`

> Read this file and `porting/CURRENT_STATUS.md` together. This file is updated at checkpoints. A commit can contain work in progress; never infer runtime success from a commit alone. No credentials, sudo passwords, GitHub tokens, private signing keys, or production secrets belong in this repository.

## 1. Current objective

1. Patch and boot-test the user-supplied Bliss OS 6.9.9-zenith x86_64 kernel, then prove APatch HELLO, SU, runtime/embedded KPM, and unpatch with stock negative controls.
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
| Native kptools system-zstd build | PASS |
| Native kptools vendored-zstd build | PASS |
| Fresh x86_64 payload relocation test | PASS: entry 0, 538/538 relative relocations, no TEXTREL, raw BSS included |
| Freestanding x86_64 HELLO/SU/KPM test initramfs | Built successfully; stock negative control verified |

Important evidence files on the original machine:

- `apatch-validation/SESSION_STATUS.md`
- `apatch-validation/logs/bliss-zenith-stock-cpu-max-boot.log`
- `apatch-validation/logs/bliss-stock-full-harness-negative-control.log`
- `apatch-validation/logs/bliss-repacked-stock-full-harness.log`
- `apatch-validation/logs/verify-x86-64-relocations.log`
- `apatch-validation/logs/debian-i386-stock-boot.log`
- `apatch-validation/scripts/run_qemu_case.sh`

## 3. Source fixes already made

- `KernelPatch/tools/CMakeLists.txt`: support MSYS and Debian/Ubuntu zstd target names while retaining the vendored fallback; both build modes passed.
- `KernelPatch/tools/x86_64.c`: removed a write to nonexistent/unused `orig_flat_size`.
- Restored missing `KernelPatch/kernel/kpimg-x86.lds` and `kpimg-x86_32.lds` (the latter is now being modified by the bootstrap module).
- Fresh GCC x86_64 payload is 714848 bytes and passes `porting/tests/verify_x86_relocations.py` (538/538). Historical LLVM report used 539/539 and 720632 bytes; this is a new baseline, not the old binary.
- `KernelPatch/kernel/include/stdint.h`: `int64_t`/`uint64_t` and intmax types now use `long long`; this fixes the i386 serialized-preset truncation.
- `KernelPatch/kernel/include/preset.h`: added compile-time assertions for 64-bit types and serialized sizes (`setup_preset_t=0x548`, `preset_t=0x588`). Freestanding compile checks pass for both m64 and m32.
- `KernelPatch/tools/kpm.c`: bounded `.kpm.info` scan now checks offset zero before advancing; this targets the i386 `version=(null)` parser bug. Rebuild/retest is pending.

## 4. Bliss patch blocker and selected design under review

The first current-source patch attempt is preserved at `apatch-validation/logs/bliss-patch-v1.log`. It **did not emit an image**. Kallsyms and `start_kernel` resolved, but no accepted roughly 700-KiB in-place hole exists and the injector stopped at its last-segment safety guard.

Do not bypass the guard by writing into live `.bss`/`.brk`: the Bliss target clears those regions before `start_kernel`. Also, `p_memsz` alone cannot make the decompressor copy a payload; this vendored 6.9 decompressor copies `p_filesz` only.

The decompressor analysis recommends a sixth, last-copied, fully aligned `PT_LOAD` at old `VO__end`, with its file bytes inserted immediately before the ELF relocation trailer:

- Existing five PHDRs and legacy segment contents stay intact; the new LOAD is copied last.
- Do not materialize target BSS/BRK and do not change section offsets/e_shoff when insertion is after the section-header table.
- Preserve the relocation trailer contiguously at the new EOF.
- Keep payload physical/virtual end inside the already mapped final 2-MiB PMD.
- Make `init_size` account for both new `output_len` and flat memory extent; flat-only math is insufficient.
- Store enough original geometry for exact list/unpatch and restore PHDR count, inserted bytes, header backup, and reservation fields.
- Measure actual gzip stream size against the original slot; do not assume the zero alignment prefix guarantees fit.

For the empty-extras extended-path example, raw kpimg is `0xae860`, mandatory extra terminator is `0x80`, and `N=ALIGN_16(runtime)+8=0xae8e8`. Recompute all fields for actual extras rather than hard-coding this example.

Independent ELF/injector/adversarial reviews are still needed before implementation. No patched Bliss runtime pass exists yet.

## 5. Native i386 implementation in flight

The audit confirmed the old i386 code was scaffold, not near-complete. Parallel module work is implementing:

- **Bootstrap:** Makefile/linker/entry/runtime/predata; pre-C self-relocation, full raw BSS, predata/symbol init, correct flat-to-VA math and extents.
- **Injector:** `tools/x86_32.c`; remove OOB second copy, repair list/unpatch blob-base-vs-header-offset validation and extras bounds.
- **Hooks:** i386 byte-layout `hook_t`, decoder/relocation, chains and fp hooks, real hotpatch/longjmp behavior.
- **Syscall/supercall:** native i386 pt_regs/argument order, correct syscall metadata, full authenticated commands, low-32-bit `(0x1158<<16)|cmd` wire protocol while preserving x86_64 ABI.
- **KPM:** correct SHT_REL/RELA target section via `sh_info`, R_386_32/PC32/PLT32 and strict unsupported-relocation rejection.
- **Test harness:** freestanding i386 int80 HELLO/SU/KPM init and reproducible build script.

Additional host blockers that still need integration work:

- `tools/patch.c` currently duplicates i386 kallsyms analysis/fill and has the old unpatch offset assumption; coordinate with `tools/x86_32.c` before editing.
- Debian i686 uses XZ and `CONFIG_KALLSYMS_ALL=n`; current 32-bit kallsyms marker analysis fails. Need strict false-candidate rejection/fallback and independent symbol verification.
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

- **Bliss:** stock -> repacked stock -> patched boot -> HELLO `0x11581158` -> SU uid/euid 1234 -> runtime KPM with `qemu-ok` -> embedded KPM -> unpatch stock behavior -> repeated KASLR and SMP runs.
- **i386:** stock PAE/non-PAE -> correct-codec repack -> patch/list -> patched HELLO -> SU -> runtime and embedded KPM -> unpatch -> KASLR variants. A Linux banner alone is never a pass.
- **Android:** full OS/recovery/apd/flash flows remain unproven even if minimal initramfs tests pass.
- **Release:** no x86 APK ABI gate until runtime acceptance. Existing artifacts remain debug-signed/unsigned and not production-ready.

## 8. Checkpoint policy

Commit and push coherent checkpoints on `port/x86-x86_64`. Update this file after each implementation or test milestone, clearly marking WIP versus verified results. If the session disconnects during module work, inspect the actual files and run the integration sequence rather than assuming an agent finished. Never commit tokens or local validation inputs.
