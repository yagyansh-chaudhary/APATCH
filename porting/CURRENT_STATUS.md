# APatch → x86/x86_64 Port — CURRENT STATUS

**Updated:** 2026-12-15 (supersedes the 2026-11-28 status and older phase reports)
**Primary target:** KernelPatch engine + APatch manager on x86_64
**Build host:** Windows 11, MSYS2, LLVM 23.1.7, GNU Make/CMake, QEMU 11.1.4
**Runtime test kernel:** Ubuntu **7.0.0-44-generic**, zstd payload, KASLR enabled

> Read this file first when resuming. Older documents in `porting/reports/` are
> historical evidence, not current readiness claims. This file distinguishes
> source/build checks, emulated runtime checks, and unverified device workflows.

---

## 2026-12-18 continuation update

**Read `../progress.md` first for the latest checkpoint.** The supplied Bliss
6.9.9-zenith kernel now passes fresh QEMU tests for HELLO, SU uid/euid 1234,
runtime and embedded KPM, KPM control/list/info/missing/unload/reload, repeated
KASLR boots and SMP2. Patch->unpatch restores the exact original SHA-256, and the
restored image passes the stock negative control. Evidence:
`reports/bliss-zenith-v6-acceptance.md` and the v6 logs. This is minimal-Linux-
initramfs validation, not full Android OS, recovery, or physical-device proof.

Native i386 stage-1 integration builds a recognized static-PIE payload with 671
relative relocations, no undefined symbols/TEXTREL and complete raw BSS. KPM
loader, hook, syscall/supercall and userspace ABI implementations are integrated,
and PAE/non-PAE stock negative controls pass. **No patched i386 runtime pass yet:**
Debian kallsyms, codec-preserving repack, large-payload placement, current/cred
and SU-lifecycle work continues in stage 2. Manager x86 packaging stays disabled.

The older Ubuntu-oriented sections below remain useful reference evidence but do
not supersede this update.

---

## 1. Verified working

| Area | Current verified result | Evidence |
|---|---|---|
| x86_64 payload | LLVM build succeeds; 720632-byte raw blob, **539/539** relative relocations covered, no text relocations | `reports/x86_kp_symbol_relocation_build.log` |
| Relocation regression | Export records for `printk` and `kpver` relocate to runtime VAs; startup rejects a relocated `_kp_rela_end` pointer | `tests/verify_x86_relocations.py` |
| Native kptools | Windows/MSYS build succeeds; patch/list/unpatch, standalone kpimg/KPM inspection, and restored upstream CLI options work | `reports/kptools_msys_build.log`, QEMU logs below |
| Stock control | Unmodified Ubuntu kernel boots; static init runs; HELLO returns `ENOENT` as expected | `reports/ubuntu-7.0-stock-boot-v2.log` |
| Patched boot | Patched kernel reaches userspace across multiple KASLR bases | `reports/ubuntu-7.0-patched-v4-kpm-su.log` |
| HELLO supercall | Returns **`0x11581158`** | Same log: `KPTEST: HELLO OK` |
| SU | `SUPERCALL_SU` returns 0 and both real/effective UID become **1234**; previous NULL-kfunc crash does not recur | Same log: `KPTEST: SU OK` |
| Runtime KPM | `/hello.kpm` loads, module count becomes 1, `hello init` runs, and its argument is preserved as **`qemu-ok`** | Same log: `KPTEST: KPM LOAD OK`, `hello init, event: load-file, args: qemu-ok` |
| Embedded KPM | Patch-time `-M ... -T kpm -V EXTRA_EVENT_PRE_KERNEL_INIT` loads during boot with `extras num=1` | `reports/ubuntu-7.0-patched-v4-embedded-kpm.log`: `hello init, event: pre-kernel-init` |
| In-process zstd | Repack succeeds with external `zstd` deliberately unavailable; resulting image passes HELLO/SU/KPM boot tests | `reports/ubuntu-7.0-library-zstd-boot.log` |
| Unpatch | `kptools -u` produces a bootable stock-behavior image; HELLO again returns `ENOENT` | `reports/ubuntu-7.0-restored-v4-boot.log` |
| x86_32 payload | Builds and links as ELF32; **build-only, not runtime-supported** | `reports/x86_32_llvm_build.log` |
| Android kptools | x86_64 Android PIE builds with NDK r29 and vendored zstd | `reports/android_kptools_x86_64_build.log` |
| apd | Release build succeeds for `aarch64-linux-android` and `x86_64-linux-android` | `APATCH/apd/target/` |
| Supercall C++ ABI test | `ver_and_cmd=0xd0911581000` matches expected; static NDK binary exits 0 | `reports/supercall-abi-test-v2.log` |
| Release bundle | Eight artifacts (including `kpuser.zip`) pass size and SHA-256 verification | `dist/MANIFEST.txt`, `scripts/verify_release_manifest.py` |

The patched QEMU tests use `noapic` to avoid an emulator-specific IO-APIC timer
panic. The unmodified control boots without that workaround. No physical device
or Android-x86 installation has been tested.

## 2. Important defects fixed in this continuation

1. **Orphan exported-symbol relocations:** `.rela.kp.symbol` was outside
   `_kp_rela_start.._kp_rela_end`, leaving exported records at link-time VAs.
   The linker script now includes it, and the Makefile checks that the runtime
   range covers every relative relocation.
2. **Startup loop read its own unrelocated end pointer:** LLVM emitted a GOT
   reference for `_kp_rela_end`, causing zero relocations to run. Both bounds are
   now explicitly RIP-relative. The regression test rejects a relocated pointer
   to the table end.
3. **Wrong fourth syscall argument:** x86_64 uses `r10`, not `rcx`, for argument
   four. `syscall_argn_slot()` and raw-syscall setup now use `r10`; KPM path and
   argument copying are verified.
4. **kptools CLI regression:** restored `unpack`, `repack`, `-f`, `-S`, boot-image
   handling, and standalone `-l -k`/`-l -M`; retained extra-event normalization,
   x86_32 listing, and argument validation.
5. **XZ payload support:** added the matching XZ Embedded x86 BCJ decoder and
   fixed `XZ_UNSUPPORTED_CHECK` handling (continue, do not reset to the header).
   A Debian 6.1 xz payload now decompresses successfully.
6. **Android zstd dependency:** vendored zstd sources are used only when no
   package exists. In-process compression removes the Android device-side CLI
   dependency and is boot-tested.
7. **Manager packaging:** restored `jniLibs` source configuration, `preBuild`
   dependencies, Java/Kotlin settings, recovery resource merging, and local
   x86_64 asset staging. Missing-Git and Kotlin import failures were fixed.
   `magiskpolicy` now runs through the apd symlink instead of a nonexistent
   `libmagiskpolicy.so`.
8. **Test harness:** fixed `geteuid` to syscall 107 and wrote executable modes
   explicitly into the newc initramfs instead of relying on Windows `chmod`.

## 3. Open / unsupported items

1. **32-bit x86 is NOT supported.** It builds, but `supercall_install()` and
   syscall dispatch remain stubs, older absolute-address audit concerns are not
   closed, and there is no 32-bit boot test. The manager APK and ABI gate now
   ship arm64 + x86_64 only.
2. **Debian 6.1 kallsyms fallback remains unresolved.** XZ decompression works,
   but patch-time `start_kernel` resolution fails on `linux-image-6.1.0-50-amd64`.
   Its names table has 94,101 real symbols plus one empty padding record and no
   `kallsyms_names` anchor. Do not generalize Ubuntu's success to this kernel.
3. **W+X mappings remain.** The permission finalizer reduces the last report
   from 512 to **277 W+X pages**, but the warning is not eliminated. Hook/KPM
   executable pools need a stricter permission design before this can be called
   hardened. Evidence: `ubuntu-7.0-patched-v4-kpm-su.log`.
4. **Real Android-x86 and recovery flows are unverified.** No on-device patch,
   flash, apd startup, recovery install/uninstall, or ESP write has been run.
   Existing recovery checks are still mocked/source-level only.
5. **CI is not exercised.** The app workflow references a single-repository
   checkout, while x86_64 assets currently come from the sibling workspace.
   A workspace-aware CI job must build/stage them before claiming green CI.
6. **Release artifacts are unsigned.** `dist/MANIFEST.txt` gives integrity, not
   authenticity. Follow `dist/SIGNING.md` before distribution.
7. **Other tool/kernel combinations need validation.** `-d --arch`, non-Ubuntu
   kallsyms layouts, and lz4/lzma/bzip2 repacking are not covered by the passing
   Ubuntu zstd and Debian xz tests.
8. **Unpatch is not byte-identical** on zstd kernels (.BTF zeroing and recompression
   change bytes). It is boot-tested as stock-behavior, not a binary roundtrip.

## 4. Android build status

- SDK platform/build tools, CMake 3.31.6, NDK 29.0.14206865, Rust GNU host,
  cargo-ndk, and both Rust Android targets are installed locally.
- Android x86_64 kptools and both apd binaries build successfully.
- `stageKpimgX86_64`, `stageKptoolsX86_64`, and `mergeScripts` pass in Gradle.
- **Debug and release APK assembly and content inspection pass:** both ABIs
  include apd, apjni, kptools, busybox, and bootctl; both kpimg payloads and
  recovery `update-binary`/`updater-script` are present.
- Release APK v2 signature verification passes, but its signer is **Android
  Debug**, not a production key.
- See `CURRENT_ANDROID_STATUS.md` and `reports/apk_verification.md` for package
  paths, hashes, and remaining device/CI checks. No APK should be described as
  device-ready merely because it assembles.

## 5. Reproduce the verified core loop

From the workspace root, with MSYS2 and LLVM installed:

```bash
# x86_64 payload + relocation checks
bash porting/scripts/build_x86_llvm.sh
python -I porting/tests/verify_x86_relocations.py \
  KernelPatch/kernel/kpimg-x86.elf KernelPatch/kernel/kpimg-x86

# Native kptools and freestanding SU/KPM initramfs
bash porting/scripts/build_host_tools_msys.sh
bash porting/scripts/build_qemu_test_initramfs.sh

# Patch (example path; replace with your own readable test kernel)
porting/build/kptools-msys/kptools.exe -p \
  -i porting/build/hostkernel/ubuntu-7.0/host-kernel.bzImage \
  -k KernelPatch/kernel/kpimg-x86 \
  -o porting/build/hosttest/patched.bzImage \
  -s port-superkey-1158
```

From Windows PowerShell:

```powershell
.\porting\scripts\qemu_boot_windows.ps1 `
  -Kernel .\porting\build\hosttest\patched.bzImage `
  -Initrd .\porting\build\hosttest\initramfs-kpm-su.cpio.gz `
  -Log .\porting\reports\patched.log `
  -ExtraCmdline noapic
```

Required markers: `KPTEST: HELLO OK`, `KPTEST: SU OK`,
`KPTEST: KPM LOAD OK`, and `hello init, event: load-file, args: qemu-ok`.

## 6. Distribution

`porting/dist/` was regenerated from the validated sources. The previous
2026-11-08 bundle is preserved as `porting/dist-2026-11-08/`.

```bash
python -I porting/scripts/verify_release_manifest.py porting/dist
```

All eight artifacts currently pass, including `kpuser.zip` with upstream content
parity. The bundle remains unsigned and the 32-bit payload/KPM are explicitly
marked experimental.
