# APatch → x86 / x86_64 Port — Final Port Report (Phase 6)

> **2026-12-15 status update:** This document is now historical. The authoritative
> status is `CURRENT_STATUS.md`. Since the last section below was written, the
> x86_64 KPM relocation, startup GOT, fourth-syscall-argument, SU, embedded KPM,
> unpatch, and in-process-zstd paths have all passed QEMU runtime tests on Ubuntu
> 7.0.0-44. The 32-bit runtime remains unsupported and device/CI readiness is not
> implied by older “DONE” labels.

**Project root:** `C:\Users\user\Desktop\apatch\APATCH PORT`
**Date:** 2026-11-05 (updated this session; original 2026-10-30)
**Upstream:** KernelPatch 0.13.9, APatch 11224
**Sources of truth:** every status claim below is taken from `PROGRESS.md` and
`porting/PORTING_PLAN.md` (which record the verified test evidence). No test
result is claimed here that is not recorded there.

---

## 1. Scope — what "port" means

APatch roots Android by **patching the kernel image** (boot.img → kernel → inject
the `kpimg` payload that provides the supercall / SU / KPM interface). Upstream
(0.13.9 / 11224) the whole chain is arm64-only. The port therefore means
(PORTING_PLAN.md §1):

> Make the **KernelPatch engine** (kptools patcher + kpimg kernel payload + KPM
> runtime) work on x86_64 and x86 kernels, and make the **APatch app + apd**
> package and drive them on x86/x86_64 devices.

Target classes:

| Target class | Examples | Kernel delivery |
|---|---|---|
| x86_64 Android VMs | Windows Subsystem for Android (WSA) | bzImage (gzip payload) inside the VM package |
| x86_64 Android PCs | Android-x86, Bliss OS | bzImage inside boot.img (Android boot image format) or EFI/grub |
| 32-bit x86 Android | old Android-x86 builds, some emulators | bzImage (ELF32 payload) |

Test target used so far: the machine's own **WSL2 6.18.40 kernel** (a real
x86_64 bzImage with KASLR enabled).

---

## 2. Current status

| Phase | Scope | Status | Evidence |
|---|---|---|---|
| Phase 1 | Boot-verified x86_64 patch pipeline (milestones M1–M9) | **DONE** | PORTING_PLAN.md §3 — incl. **M8: patched kernel boots in WSL2, payload prints in dmesg, kernel healthy** (dmesg: `KP x86: payload alive (kernel 6.18.40, kp 0.13.9)`), M9 byte-perfect unpatch roundtrip |
| Phase 2 | kptools userspace completeness for x86 | **DONE** (per PROGRESS.md) | `tools/kpm.c` EM_X86_64; new `tools/x86_64.c` `inject_x86_kpimg_with_extra()`; `tools/patch.c` full x86 patch path with extras, calls `fillin_patch_config()` + `analyze_kallsym_info()`; `patch_update_x86` fixed (extra configs from CLI — fixes segfault); circular `image.h`↔`patch.h` dependency fixed; kptools builds via cmake (753 KB; `kptools-linux-x86_64` 1.2 MB in `porting/build/`) |
| Phase 3 | x86_64 kernel runtime (the heart of the port) | **WIRED & BUILDS** (boot test of full runtime pending) | PROGRESS.md "KernelPatch Engine": `kernel/x86/patch.c` full patch chain (panic/rest_init/kernel_init hooks, `supercall_install`, `su_compat_init`, `kstorage_init`, KPM loader, extra events); hook engine `x86/hook.c`; KASLR-safe trampoline; CET IBT entry `entry.S`; `patch/module/relo.c` x86_64 relocations; `asm/elf.h` TLS + 32-bit constants; **`kpimg-x86` (236 KB) builds via `make x86`** |
| Phase 4 | 32-bit x86 (i386) | **DONE — build-verified** (no 32-bit boot test yet) | PROGRESS.md x86_32 section: `x86_32/patch.c` full chain with x86_32 syscall numbers; `module-x86_32/` Elf32 relocations (R_386_32, R_386_PC32, EM_386); `common-x86_32/`, `include-x86_32/`, `ksyms-x86_32/`, `asm-x86_32/` headers; `symbols_x86_32.c`; toolchain `i686-linux-gnu-gcc-16`; **`kpimg-x86_32` (501 KB) builds via `make x86_32`** |
| Phase 5 | APatch app + apd (gradle side) | **DONE** (per PROGRESS.md) | `APatch/app/build.gradle.kts`: x86_64/x86 ABI filters, x86_64 asset download tasks, cargo-ndk targets; `Natives.kt`/`apjni.cpp`/`supercall.h` arch-agnostic via `__NR_supercall` from `scdefs.h`; `scdefs.h` per-arch syscall numbers (arm64=45, x86_64=76, x86=92 (i386 __NR_truncate=92)); jailbreak gated off on x86 (GKI .ko assets are arm64-only) |
| Phase 6 | Packaging & docs | **DONE (this document)** | This report; `porting/scripts/package_release.sh` + `porting/dist/` release layout with `MANIFEST.txt` (sizes + sha256) and `README.txt`; arm64-only notes updated in `KernelPatch/README.md` + `KernelPatch/doc/`; file list in `porting/reports/phase6_docs.md` |

Build tests recorded as PASS in PROGRESS.md: `make x86` (236 KB), `make x86_32`
(501 KB), kptools cmake build (753 KB), plus the M1–M9 milestone tests of
PORTING_PLAN.md §3 against the real WSL2 6.18.40 kernel.

---

## 3. The x86_64 boot contract (as implemented)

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

Key properties (PROGRESS.md "Key Design Decisions" + PORTING_PLAN.md §4/§6):

- **Hook at `start_kernel`**: clean 5-byte slot at a function entry, reached
  after paging is up, so the payload can use kernel APIs immediately. Four
  accepted hook-site forms (see diagram).
- **KASLR-safe trampoline**: `push rax; call rel32; pop rax; ret` — everything is
  intra-image (rel32 / RIP-relative); no absolute VAs anywhere, so the payload is
  KASLR-proof by construction (verified booting the KASLR-enabled WSL2 kernel, M5/M8).
- **Flat-offset preset**: kptools records flat-image offsets only; the payload
  converts them to VAs at runtime (delta = self VA − setup offset).
- **IBT**: the x86_64 payload entry begins with `endbr64` (CET IBT-safe, M6); the
  trampoline uses an indirect call.
- **Compression**: GNU gzip first (WSA's strict loader), zlib fallback — accepted
  by mainline/WSL2 decompressors and **boot-proven on WSL2** (M8); libdeflate /
  zopfli available for tighter packing. xz/lz4/lzma payload support is still open.
- **CRC fidelity**: the original trailing word is preserved on unpatch (modern
  kernels ship zeros; nothing verifies a CRC) — byte-perfect roundtrip verified (M9).

---

## 4. Build instructions

```bash
# x86_64 kernel payload  → KernelPatch/kernel/kpimg-x86  (~236 KB)
cd "/home/yash/Downloads/APATCH PORT/KernelPatch/kernel"
make x86

# 32-bit x86 kernel payload → kpimg-x86_32 (~501 KB), i686-linux-gnu toolchain
make x86_32

# kptools (host patcher, x86_64 Linux) → kptools / kptools-linux-x86_64
cd "/home/yash/Downloads/APATCH PORT/KernelPatch/tools"
cmake -B build && cmake --build build        # or: make
# artifacts are exported to porting/build/ by the porting scripts

# Release layout (kpimg-x86, kpimg-x86_32, kptools variants, MANIFEST.txt, README.txt)
"/home/yash/Downloads/APATCH PORT/porting/scripts/package_release.sh" [output-dir]
# default output dir: porting/dist
```

Build environment used: Linux 7.3.0-10-generic (Ubuntu), gcc 15.2, cmake 4.3;
32-bit cross toolchain `i686-linux-gnu-gcc-16` / `i686-linux-gnu-ld` /
`i686-linux-gnu-objcopy`.

---

## 5. Patch / unpatch commands

From PROGRESS.md "IMMEDIATE NEXT ACTIONS" and `kptools --help` (run from
`porting/build/` or the release `dist/` dir):

```bash
cd "/home/yash/Downloads/APATCH PORT/porting/build"

# 1. Basic patch (no extras)
./kptools-linux-x86_64 -p wsl-kernel.bzImage kpimg-x86 wsl-test.bzImage "testkey123"
#    (equivalent long form: -p -i wsl-kernel.bzImage -k kpimg-x86 -o wsl-test.bzImage -s "testkey123")

# 2. Patch with extras (embedded KPM at patch time)
./kptools-linux-x86_64 -p -i wsl-kernel.bzImage -k kpimg-x86 -s "testkey123" -o wsl-test-extra.bzImage \
  -M "/home/yash/Downloads/APATCH PORT/KernelPatch/kpms/demo-hello/hello.kpm" -T kpm -V "EXTRA_EVENT_PRE_KERNEL_INIT"

# 3. Inspect / unpatch
./kptools-linux-x86_64 -l -i wsl-test.bzImage                       # list patch info
./kptools-linux-x86_64 -u -i wsl-test.bzImage -o wsl-kernel-orig.bzImage  # unpatch
```

After booting a patched kernel, verify the supercall from userspace (x86_64):

```c
syscall(76, "testkey123", ver_and_cmd("testkey123", SUPERCALL_HELLO));  // expect SUPERCALL_HELLO_ECHO
```

Supercall numbers (per-arch, `scdefs.h`): **arm64 = 45, x86_64 = 76, i386 = 92**.

WSL2 boot test (run from **Windows PowerShell**, not inside WSL — it shuts WSL down).
Use the v3 harness (PowerShell-written `.wslconfig` with a forward-slash `kernel=`
path, synchronous boot, in-VM verification + supercall in the same boot):

```powershell
.\porting\scripts\boot_test_v3.ps1 porting\build\boottest\rtB.bzImage
```

⚠️ WSL 3.0.1.0 HCS only accepts a patched bzImage that fits within the ORIGINAL
file size — repack the payload with the strongest gzip so the output ≤ input,
else the VM is refused with `E_INVALIDARG` and no dmesg at all.

---

## 6. Open items (NOT yet verified — do not treat as done) — updated 2026-11-05

1. **WSL2 boot of the full runtime with the FIXED payload.** Root cause of the
   silent payload was found & fixed (`x86_flat_to_va()` double-subtracted
   `setup_offset`; see `porting/reports/payload_silent_diagnosis.md`); `kpimg-x86`
   rebuilt (239400 B) with an unconditional early printk. The patched
   `rtB.bzImage` is now **rejected by HCS** (`E_INVALIDARG`, zero dmesg) because
   the repacked gzip payload outgrows the original bzImage file — WSL 3.0.1.0
   only accepts images ≤ original size (control stock boot at the same custom
   path PASSES). Next: repack within original size (tools/ workstream), then
   boot via `porting/scripts/boot_test_v3.ps1`.
2. **Supercall from userspace**: `syscall(76, "key", ver_and_cmd(...))` should
   return `0x11581158` (`SUPERCALL_HELLO_MAGIC`) on x86_64; **i386 = 92**
   (`__NR_truncate`, asm/unistd_32.h — the "351" in earlier docs was a wrong
   draft). Stock-kernel control returns ENOENT (verified). Awaiting a bootable
   patched image.
3. **SU hooks on x86_64 syscalls**: execve(59), execveat(322), openat(257),
   faccessat(269), getuid/euid/gid/egid(102/106/104/108), setfsuid/fsgid(122/123),
   setresuid/gid(117/119). Needs payload alive at boot.
4. **KPM loading with x86_64 relocations**: demo KPMs for x86_64/x86_32 build &
   validate ✅ (`porting/build/kpms/`, `porting/reports/phase6_packaging.md`);
   patch-time `-M` extras currently blocked by the kallsyms fallback failure
   (item 6); runtime load needs a bootable image.
5. ~~**x86 boot-image discovery**~~ — **DONE 2026-11-05**: `util_functions.sh`
   x86 fallback chain (BOOTIMG_FILE → sdcard → /boot/efi, /boot/grub) verified;
   see `porting/reports/phase5_app_x86.md`.
6. **Phase-2 tooling leftovers**: zstd payload decompress works; **kallsyms
   x86_64 `CONFIG_KALLSYMS_ALL=n` fallback is BROKEN** on the Ubuntu 7.3.0 zstd
   kernel (`kallsym.c:941` → `x86_64.c:1086 cannot resolve x86 start_kernel`) —
   in progress in tools/; `-l` on unpatched images works, on patched images
   blocked by the same kallsyms issue; `-d --arch` dump not done; xz/lz4/lzma
   payload codecs not done.
7. **32-bit x86 boot test** against a real 32-bit bzImage — only the build is
   verified (`kpimg-x86_32` 502656 B, rebuild-verified 2026-11-04).
8. **Release signing** — artifacts ship unsigned; `porting/dist/SIGNING.md`
   documents minisign/GPG sign+verify against `MANIFEST.txt` (done 2026-11-05).
9. ~~**App-side runtime items**~~ — **DONE 2026-11-05**: `APatchApp.kt` arch gate
   accepts arm64-v8a/x86_64/x86; per-arch `__NR_supercall` 45/76/92 in apd/app;
   versions aligned to engine 0.13.9; CI rustup targets x86_64-linux-android +
   i686-linux-android added. Kotlin/Rust compile was review-only on this host
   (no Android SDK dir / no cargo). See `porting/reports/phase5_app_x86.md`.

---

## 7. Key design decisions

1. **Hook point**: `start_kernel` (5-byte slot), chosen over `paging_init` because
   x86_64 offers clean 5-byte slots at function entries and `start_kernel` runs
   after paging is up.
2. **Position independence everywhere**: no absolute VAs in the patch; the payload
   derives its base from RIP at runtime → KASLR-proof by construction.
3. **Flat-offset preset contract**: tools record flat-image offsets; the payload
   converts to VAs at runtime (delta = self_va − setup_offset). Uniform within the
   kernel text segment (verified by the WSL2 boot test).
4. **IBT**: payload entry begins with `endbr64`; direct rel32 calls don't require
   it, but it costs nothing (M6).
5. **CRC**: preserve the original trailing word; modern kernels ship zeros and
   nothing verifies a CRC. Fidelity of unpatch > stale-checksum correctness (M9).
6. **Compression**: GNU gzip first (WSA's strict loader), zlib fallback
   (boot-proven on WSL2); lz4/xz/lzma to follow.
7. **Per-arch supercall number** in `scdefs.h` (45 arm64 / 76 x86_64 / **92 i386**),
   verified against `syscall_64.tbl` (x86_64 NR76=truncate) and the vendored
   `asm-x86_32/unistd.h` (i386 `__NR_truncate`=92; an earlier draft's 351 was
   wrong); SUPERCMD (`truncate` binary) unchanged.
8. **Jailbreak gated off on x86**: GKI `.ko` assets are arm64-only.

---

## 8. Artifacts & key files

**Build artifacts** (`porting/build/`): `kpimg-x86` (236 KB), `kpimg-x86_32`
(501 KB), `kptools` (753 KB), `kptools-linux-x86_64` (1.2 MB), plus dev builds
(`kptools-asan`, `kptools-test`) and the test input `wsl-kernel.bzImage` (untrusted
test data — never execute it; pass its path to tools as an argument only).

**Release layout** (`porting/dist/`, produced by `porting/scripts/package_release.sh`):
the kpimgs + kptools variants, `MANIFEST.txt` (size + sha256 per file), `README.txt`
(usage).

**Key source files** (see PROGRESS.md "Critical Files Modified" for the full list):

```
KernelPatch/kernel/
├── x86/patch.c                     # full x86_64 patch chain
├── x86/hook.c, x86/entry.S         # hook engine, IBT entry, KASLR trampoline
├── x86_32/patch.c                  # full x86_32 patch chain
├── patch/module/relo.c             # x86_64 relocations
├── patch/module-x86_32/            # Elf32 module + R_386_* relocations
├── linux/arch/x86/include/asm/elf.h, asm-x86_32/, patch/include-x86_32/, ...
KernelPatch/tools/
├── kpm.c (EM_X86_64), x86_64.c (inject_x86_kpimg_with_extra), patch.c (extras),
│   kallsym_x86.h, x86_64.h
APatch/app/
└── build.gradle.kts                # x86_64/x86 ABIs, downloads, cargo-ndk
```

## 2026-11-23 verification update

The November 20 x86_64 build log (`reports/x86_su_relocation_build.log`)
records a 700352-byte raw kernel payload, 538 relative data relocations and
no text relocations. The linker reported an RWX load segment. This updates the
historical 236 KB figure for that build only. The log covers the payload build,
so end-to-end runtime and APK verification remain separate open items.

The app currently configures arm64-v8a, x86_64 and x86 in its Gradle NDK filters.
The kernel tree has arm64 and x86 architecture header directories. The requested
four-way build would require establishing a 32-bit ARM target. No new build or
runtime result was recorded in this review.

The seven binaries listed in the November 8 distribution manifest passed SHA-256
verification on November 23. The bundled x86_64 payload is 234344 bytes, so
this check does not validate the 700352-byte November 20 build. No APK was
found among the workspace files scanned during this check.
