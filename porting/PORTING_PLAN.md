# APatch → x86 / x86_64 Port — Master Plan & Status

> **2026-12-15:** Read `CURRENT_STATUS.md` for verified current state. The phase
> labels and open-item lists below are retained for design history; several items
> marked pending here are now fixed and boot-tested, while x86_32, physical-device
> validation, Debian kallsyms fallback, W+X hardening, and workspace-aware CI
> remain open.

**Project root:** `C:\Users\user\Desktop\APATCH PORT`
**Date started:** 2026-10-09 (overnight autonomous run)
**Repos:**
- `APatch` — upstream bmax121/APatch, stable tag **11224** (Android manager app + apd daemon)
- `KernelPatch` — upstream bmax121/KernelPatch, stable tag **0.13.9** (the engine), working branch `port/x86-x86_64`
- `porting/` — our scripts, test batteries, documents, build artifacts

---

## 1. What "porting APatch to x86/x86_64" means

APatch roots Android by **patching the kernel image** (boot.img → kernel → inject `kpimg`
payload that provides the supercall/SU/KPM interface). Today the whole chain is arm64-only.
Android-on-x86 exists in three real forms:

| Target class | Examples | Kernel delivery |
|---|---|---|
| **x86_64 Android VMs** | Windows Subsystem for Android (WSA) | bzImage (gzip payload) inside the VM package |
| **x86_64 Android PCs** | Android-x86, Bliss OS | bzImage inside boot.img (Android boot image format) or EFI/grub |
| **32-bit x86 Android** | old Android-x86 builds, some emulators | bzImage (ELF32 payload) |

So the port = make the **KernelPatch engine** (kptools patcher + kpimg kernel payload +
KPM runtime) work on x86_64 and x86 kernels, and make the **APatch app + apd** package and
drive them on x86/x86_64 devices.

## 2. State of the world at project start (upstream 0.13.9 / 11224)

A major discovery: upstream KernelPatch **already contains an in-progress x86_64 userspace
pipeline** (developed against WSA kernels):

- `tools/x86_64.c` — complete bzImage load/decompress (gzip→vmlinux ELF64→flat), kallsyms
  analysis, kpimg injection, unpatch, repack (gzip -9 with zlib fallback, slot-fitted).
- `kernel/x86/` — a **bootstrap-only** x86_64 payload (3 files: entry.S, setup.c,
  x86_start.c) that validates the preset and prints to the serial port. **No SU, no
  supercall, no KPM loader, no hook engine.**
- 32-bit x86: **nothing** (a dead enum value in `kallsym.h`).
- APatch app/apd: **arm64-only** packaging, arm64-only arch gate, `__NR_supercall 45`.

Gaps we must close (verified by analysis of all three codebases):

**Engine (KernelPatch):**
1. Hook-site rigidity: only a 5-byte ftrace NOP at start_kernel was accepted.
2. KASLR: the trampoline embedded an absolute VA → crashes on CONFIG_RANDOMIZE_BASE.
3. Runtime: kpimg-x86 has no supercall/SU/KPM runtime at all.
4. `patch_update_x86` rejects extras (embedded KPMs) and additional properties.
5. `patch_config_t` under-filled for x86 (only 2 of ~15 symbols resolved).
6. KPM loader is arm64-ELF only (`EM_AARCH64`, `R_AARCH64_*` relocations).
7. kallsyms: no x86 fallback for CONFIG_KALLSYMS_ALL=n; arm64 VA constant in retry path;
   32-bit x86 paths unwritten (0xff800000 mask wrong for x86-32, etc.).
8. bzImage payload compression: gzip only (no xz/lz4/lzma bzImages).

**App (APatch):** arm64-only ABI filters/downloads/daemons; arm64-only arch gate;
`__NR_supercall`/SUPERCMD protocol constants; no x86 boot-image discovery (EFI/grub/file
based boot); KMI/jailbreak is GKI-arm64-specific.

## 3. Verified milestones (this project, so far)

All tests run against the **real WSL2 6.18.40 kernel** (an actual x86_64 bzImage with
KASLR enabled) — see `porting/scripts/test_battery_1.sh` + `boot_test.ps1`.

| # | Milestone | Status |
|---|---|---|
| M1 | Toolchain: WSL Ubuntu 26.04, gcc 15.2, cmake 4.2, arm64 cross-gcc | ✅ |
| M2 | Baseline build of kptools + kpimg-x86 from unmodified 0.13.9 | ✅ |
| M3 | x86_64 kallsyms parsing on a real kernel (187k symbols) | ✅ |
| M4 | Robust hook-site detection (ftrace NOP @0; endbr64+NOP @+4; endbr64+`call __fentry__` @+4; `call __fentry__` @0, kallsyms-verified) | ✅ committed |
| M5 | KASLR-safe position-independent trampoline (`push rax; call rel32; pop rax; ret`) | ✅ committed |
| M6 | CET IBT-safe payload entry (`endbr64`) | ✅ committed |
| M7 | Runtime printk reporting from inside the patched kernel (flat→VA delta computed from RIP at runtime) | ✅ committed |
| M8 | **Boot test: patched kernel boots in WSL2, payload prints in dmesg, kernel healthy** | ✅ committed `48a4efc` |
| M9 | Byte-perfect unpatch roundtrip (preserve original trailing word; modern kernels have no CRC) | ✅ committed `5dc8513` |

Boot-test evidence (dmesg of the patched 6.18.40 WSL2 kernel):
```
[    0.000000] KP x86: payload alive (kernel 6.18.40, kp 0.13.9)
[    0.000000] KP x86: kallsyms_lookup_name flat +0x3be2f0, start_kernel flat +0x22afb00, trampoline flat +0x1e8fdf0
```

## 4. The x86_64 boot contract (as now implemented)

```
bzImage ──gzip──> vmlinux ELF64 ──PT_LOAD──> flat physical image (phys_base 0x1000000)
                                                    │
kallsyms (flat offsets)                             │
  start_kernel ──hook site──> 5-byte slot           │
     ├─ ftrace NOP at +0            (FUNCTION_TRACER)│
     ├─ endbr64 + NOP at +4         (+ IBT)          │
     ├─ endbr64 + call __fentry__   (WSL2-style)     │
     └─ call __fentry__ at +0                        ▼
zero-run hole in the X segment:  [ kpimg blob ][ 16-align ][ trampoline ]
patched: call rel32 ──> trampoline: push rax; call rel32 <kpimg_x86_entry>; pop rax; ret
kpimg_x86_entry (endbr64; pushfq; push all GPRs) ──> kpimg_x86_start:
  - RIP-relative self location;  flat→VA delta = header_va − setup_offset
  - resolve _printk/kallsyms_lookup_name from preset flat offsets
  - printk "KP x86: payload alive ..."   → returns → kernel continues boot
```
Everything is intra-image (rel32/RIP-relative) → KASLR-safe. The preset carries
flat-image offsets only; the payload computes all VAs at runtime.

## 5. Remaining work — phased plan

### Phase 1 (DONE): boot-verified x86_64 patch pipeline
See §3. Commits on `port/x86-x86_64`.

### Phase 2: x86_64 userspace completeness (kptools) — DONE per PROGRESS.md (2026-10-29)
- [x] Hook-site detection, KASLR trampoline, IBT, CRC fidelity (M4–M9)
- [ ] `kptools -l -i <bzImage>` (app depends on it for patch info display)
- [x] Fill the full `patch_config_t` + `map_symbol_t` via the existing arch-neutral
      `fillin_patch_config`/`fillin_map_symbol` helpers (panic, rest_init, kernel_init,
      copy_process, cgroup_post_fork, avc_denied, slow_avc_audit, input_handle_event,
      CFI triple, memblock family) — required by the runtime SU path
      — `tools/patch.c` now calls `fillin_patch_config()` + `analyze_kallsym_info()` (PROGRESS.md)
- [x] Extras support (embedded KPMs at patch time): define the x86 extra layout
      (suffix/second hole), remove the `patch_update_x86` rejects, `-a` additional strings
      — `tools/x86_64.c` `inject_x86_kpimg_with_extra()` (KPMs/shell/extras) + full x86 patch path
      with extras in `tools/patch.c`; `patch_update_x86` fixed to initialize extra configs from CLI (PROGRESS.md)
- [ ] kallsyms: x86_64 fallback anchor for CONFIG_KALLSYMS_ALL=n (byte-pattern anchor at
      `rest_init`/`start_kernel` prologues instead of arm64 vectors/pid_vnr);
      arch-aware retry base (0xffffffff81000000, or PT_LOAD-derived) in analyze retry #3
- [ ] `-d --arch x86_64|arm64` option (dump currently assumes ARM64 for flat images)
- [ ] Non-gzip bzImage payload support (xz/lz4/lzma via bundled codecs) for distro kernels
- [x] KPM metadata: accept `EM_X86_64` in `tools/kpm.c` — DONE (PROGRESS.md: `kpm.c` updated, EM_X86_64 support for KPM info extraction)

### Phase 3: x86_64 kernel runtime (the heart of the port) — FULL RUNTIME WIRED & BUILDING per PROGRESS.md (2026-10-29); boot re-test of full runtime still open
**Done so far (committed on `port/x86-x86_64`):**
- [x] Protocol: `__NR_supercall` per-arch in `kernel/patch/include/uapi/scdefs.h` (45 arm64 / 76 x86_64 / 92 i386;
      VERIFIED against torvalds syscall_64.tbl — x86_64 NR45=recvfrom, NR76=truncate). SUPERCMD (`truncate`
      binary) unchanged (libc picks per-arch). App/apd need matching per-arch constants (their scdefs copies).
- [x] **x86_64 inline hook engine** (`kernel/x86/hook.c`, ~1000 lines, COMPILES + LINKS into kpimg-x86):
  - conservative x86_64 instruction length decoder (prologue forms; RIP-rel + E8/E9 relocation with
    disp32 rewrite; unknown encodings refused with HOOK_BAD_RELO)
  - CR0.WP text-write bypass, 5-byte `jmp rel32` entry patch, relo buffer + jump-back
  - C transit templates `_transit0/4/8/12` + `_fp_transit*` (sections `.transit*.text`, copy-safe:
    all calls indirect — VERIFIED by objdump), per-chain stub `movabs r10, chain`
  - hook/hook_wrap/hook_chain_add/fp_hook_wrap mirroring the arm64 engine API exactly (fargs compatible)
  - 512KB hook arena in `.data.x86_hook` (initialized zeros: present in blob, injector verifies the hole;
    compresses to ~nothing in the bzImage payload slot)
  - `include/hook.h`: x86 hook_t layout under `#ifdef CONFIG_X86_64`; `kpimg-x86.lds` collects the new
    sections; `kernel/Makefile` X86_OBJS += x86/hook.x86.o + base/baselib.x86.o + base/sha256.x86.o
  - NOTE: install writes are NOT SMP-safe (no int3 dance) — safe for boot-time hooks (pre-SMP);
    KPM runtime hooks later need text_poke-style sequencing (documented limitation)

**Next concrete steps (continuation order):**
1. `kernel/linux/arch/x86/include/asm/` shims: ptrace.h (x86_64 pt_regs), current.h (GS-based
   `pcpu_hot`/`current_task` per-cpu read, override/revert via per-cpu slot write), processor.h
   (cpu_relax=pause), thread_info.h (in-task thread_info for 6.2+), cmpxchg.h/atomic.h
   (lock-prefixed), elf.h (R_X86_64_*), cacheflush.h (coherent); `linux/include/uapi/asm-x86_64/unistd.h`
   (NR constants) + arch switch in `patch/include/syscall.h` (include + syscall_argn field-pointer
   mapping di/si/dx/cx/r8/r9)
2. [x] Wire the shared runtime into the x86 build (add to X86_OBJS, fix compile errors):
   `base/{predata,symbol,tlsf}` + `patch/{patch,ksyms/*,common/*,module/*}` (+ `patch/android/*` for
   ANDROID builds); port the portable globals from `base/start.c` (kallsyms_lookup_name, printk,
   vsnprintf, kver/kpver, boot log, kallsyms_on_each_match_symbol, link/runtime_base) into a new
   `x86/x86_runtime.c`; extend `x86_start.c` to run: start_init → predata_init → symbol_init → patch()
   — DONE per PROGRESS.md "KernelPatch Engine": NEW `kernel/x86/patch.c` full patch chain
   (panic/rest_init/kernel_init hooks, supercall_install, su_compat_init, kstorage_init, KPM loader,
   extra events); `kpimg-x86` (236KB) builds via `make x86`
3. `patch/common/syscall.c` x86_64 branches: `syscall_init` resolves `sys_call_table` (absent on
   6.11+), wrapper detect via `__x64_sys_openat`, prefix `__x64_`; `syscall_dispatch_init` hooks
   `x64_sys_call(regs, nr)` (same shape as arm64 invoke_syscall: arg0=regs, arg1=nr; do_syscall_64
   does trace_enter/exit around it → skip_origin semantics identical); compat stubs for now
4. `patch/common/sysname.c`: generate the x86_64 NR→name table from `arch/x86/entry/syscalls/syscall_64.tbl`
   (authoritative copy already fetched this session; regenerate via script), guarded by #ifdef
5. [x] `patch/module/{module,relo}.c`: accept `EM_X86_64`; add R_X86_64_64/PC32/PLT32(→PC32) to
   apply_relocate_add (mirror relo.c:190 arm64 switch); kpm.c EM check in tools too
   — DONE per PROGRESS.md: `kernel/patch/module/relo.c` fixed with x86_64 relocations
   (R_X86_64_64, PC32, GOT32, PLT32, RELATIVE, GLOB_DAT, JUMP_SLOT, GOTPCREL, 32/16/8 variants);
   `asm/elf.h` TLS relocation constants added; tools `kpm.c` EM_X86_64
6. Boot-test ladder (each step = WSL2 boot + dmesg): RT1 payload builds+boots with engine → RT2
   `hook panic rc: 0` in bootlog → RT3 supercall alive: from WSL userspace run
   `syscall(76, "key", ver_and_cmd(...))` expecting SUPERCALL_HELLO_ECHO → RT4 SU + KPM on Android
7. Injector: verify the 512KB-arena payload still finds a hole (payload now ~535KB; if the WSL2
   kernel lacks a hole that big, shrink arena or claim a second hole for the arena and record it
   in preset reserved fields)

Port notes gathered this round: arm64 `before_rest_init` order (patch.c:69): hotpatch_init →
bypass_kcfi → syscall_dispatch_init → resolve_struct → bypass_selinux → task_observer →
supercall_install → kstorage_init → su_compat_init → selinux_sepolicy_boot_init → resolve_pt_regs
→ [android: sepolicy flags + userd]. SU syscall NRs used by runtime: execve(59), execveat(322),
openat(257), faccessat(269), getuid/euid/gid/egid(102/106/104/108), setfsuid/fsgid(122/123),
setresuid/gid(117/119) — x86_64 numbers.

### Phase 4: 32-bit x86 (i386) — DONE (build-verified) per PROGRESS.md (2026-10-29); no 32-bit boot test yet
- [x] `tools/x86_32`: ELF32 payload (Elf32_Ehdr/Phdr, EM_386), flat mapping, 0xc1000000 VAs
      — `patch/module-x86_32/module.c` uses Elf32 types, EM_386, PAGE_SIZE_X86_32=4096
- [x] kallsyms X86(32): fix 4-byte address mask (0xff800000 → 0xc0000000 region),
      32-bit relative base, absolute-percpu decode, arch-aware retries
      — `tools/kallsym_x86.h` (32-bit relocations for kallsyms); x86_32 include path ordering fixed
- [x] `kernel/x86_32` payload: -m32 build, ia32 entry (pusha/popa-safe), hooks,
      32-bit trampolines (E8 rel32), separate linker script + KP_X86_32_ENTRY_OFFSET
      — NEW `x86_32/patch.c` full patch chain with x86_32 syscall numbers; `kpimg-x86_32.lds` updated;
      toolchain `i686-linux-gnu-gcc-16`/`-ld`/`-objcopy`; **`kpimg-x86_32` (501KB) builds via `make x86_32`**
- [x] KPM Elf32/SHT_REL support (R_386_32, R_386_PC32)
      — `patch/module-x86_32/relo.c` (R_386_32, R_386_PC32, etc.), `module.h`/`relo.h` Elf32 types
- [ ] Test against a real 32-bit bzImage (Android-x86 32-bit builds / i386 distro kernel)
      — STILL OPEN (build verified only)

### Phase 5: APatch app + apd — gradle side DONE per PROGRESS.md (2026-10-29)
- [x] Gradle: `x86_64` (+`x86`) ABI filters, per-arch artifact downloads
      (kpimg-x86/kptools-x86 asset names), cargo-ndk x86_64 target for apd
      — `APatch/app/build.gradle.kts` updated (x86_64/x86 ABI filters, download tasks for x86_64 assets, cargo-ndk targets)
- [ ] `APatchApp.kt` arch gate: accept x86_64/x86
- [ ] Version alignment: `kernelPatchVersion` (0.13.3), app `cpp/version` (0.13.2),
      apd embedded (0.11.1) → the actual engine (0.13.9+)
- [x] Supercall constants per-arch (see Phase 3 syscall note); SUPERCMD (`truncate`)
      verification for x86
      — `scdefs.h` per-arch syscall numbers (arm64=45, x86_64=76, x86=92 (i386 __NR_truncate=92));
      `Natives.kt`/`apjni.cpp`/`supercall.h` arch-agnostic via `__NR_supercall` from `scdefs.h`
- [ ] Boot-image discovery for x86 devices: file-based boot.img, EFI partitions, grub
      (`util_functions.sh find_boot_image`), file-target flashing; keep A/B slot paths
      gated off (isABDevice is false there)
- [x] Jailbreak mode: gate off on x86 (GKI .ko assets are arm64) unless engine ships
      x86 kernelpatch.ko builds — gated off on x86 per PROGRESS.md
- [ ] CI: rustup targets x86_64-linux-android (+i686), arch matrix or universal APK

### Phase 6: packaging & docs — DONE (2026-10-30)
- [x] Release-style artifacts: kpimg-x86 (renamed per-app contract), kptools-linux/
      kptools-android x86_64 — `porting/scripts/package_release.sh` assembles `porting/dist/`
      with kpimg-x86, kpimg-x86_32, kptools variants + MANIFEST.txt (size+sha256) + README.txt
- [x] kpuser.zip parity, demo KPMs built for x86_64 and x86_32 — completed 2026-12-15;
      x86_64 loading is boot-tested, x86_32 is build/metadata-only and unsupported at runtime
- [x] Update doc/, README claims (arm64-only → +x86_64), APatch README/fastlane
      — "x86_64 / x86_32 support (port branch)" note added to KernelPatch/README.md and
      KernelPatch/doc/{en,zh-CN}/{build,inline-hook,module}.md; PROGRESS.md points to PORT_REPORT.md
- [x] Final port report (this file §7 + PORT_REPORT.md) with full test evidence
      — `porting/PORT_REPORT.md` (canonical report); file list in `porting/reports/phase6_docs.md`

## 6. Key design decisions (recorded for posterity)

1. **Hook point**: `start_kernel` (5-byte slot). Chosen over `paging_init` (arm64's
   choice) because x86_64 offers clean 5-byte slots at function entries and start_kernel
   is reached after paging is up — the payload can use kernel APIs immediately.
2. **Position independence everywhere**: no absolute VAs anywhere in the patch; the
   payload derives its base from RIP at runtime → KASLR-proof by construction.
3. **Flat-offset preset contract**: kptools records flat-image offsets; the x86 payload
   converts to VAs at runtime (delta = self_va − setup_offset). Uniform within the kernel
   text segment (x86_64 maps text contiguously; verified by boot test).
4. **IBT**: payload entry begins with endbr64 (trampoline may be converted to indirect
   call later); direct rel32 calls don't require it, but it costs nothing.
5. **CRC**: preserve the original trailing word; modern kernels ship zeros and nothing
   verifies a CRC. Fidelity of unpatch > stale-checksum correctness.
6. **Compression**: GNU gzip first (WSA's strict loader), zlib fallback (accepted by
   mainline/WSL2 decompressors — boot-proven); lz4/xz/lzma to follow.

## 7. Test infrastructure (reusable)

- `porting/scripts/build_baseline.sh` — sync canonical repo → WSL native fs, build
  kpimg-x86 + kptools, export artifacts to `porting/build/`
- `porting/scripts/test_battery_1.sh` — unpack/kallsyms/patch/unpatch/roundtrip/info
- `porting/scripts/boot_test.ps1` — boots any bzImage in WSL2 via .wslconfig with
  automatic rollback; greps dmesg for payload lines
- `porting/scripts/check_env.sh`, `setup_toolchain.sh`, `crc_probe.py`, `verify_fentry.sh`
- Test target: the machine's own WSL2 kernel (6.18.40, KASLR on) — a real, current,
  mainline-derived x86_64 Android-class kernel
