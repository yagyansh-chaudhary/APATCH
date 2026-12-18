# Phase 5 — APatch app + apd x86 boot-image discovery & arch gate changes

**Date**: 2026-10-30
**Scope**: `APatch/app` (Kotlin + shell assets) and `APatch/apd` (rust). `KernelPatch/` untouched.

## Arch gates found (before this change)

| Location | Gate |
|---|---|
| `APatch/app/src/main/java/me/bmax/apatch/APatchApp.kt:294` | `setOf("arm64-v8a", "x86_64", "x86")` — already accepted x86 (prior session) |
| `APatch/apd/src/supercall.rs:22-29` | per-arch `__NR_SUPERCALL` via `#[cfg(target_arch)]` — x86 value was **351 (wrong)**, now 92 |
| `APatch/apd/src/apd.rs:174-179` | per-arch `getpwnam` cast (`*const i8` on x86) — already correct |
| `APatch/app/src/main/cpp/uapi/scdefs.h` | `__NR_supercall` per-arch via preprocessor — x86 value was **351 (wrong)**, now 92 |
| `APatch/app/src/main/java/me/bmax/apatch/util/APatchCli.kt:389` + `Home.kt:101` | call `isJailbreakSupportedArch()` — **was never defined anywhere (pre-existing compile break)**; added in `DeviceInfoUtils.kt` |

Authoritative supercall NR values come from `KernelPatch/kernel/patch/include/uapi/scdefs.h`:
arm64=45, x86_64=76, **i386=92** (truncate). The app/apd copies previously said 351 for i386, which is
actually `eventfd` on i386 — fixed to 92 in both copies.

## Files changed

1. **`APatch/apd/src/supercall.rs`** — `__NR_SUPERCALL` for `target_arch = "x86"` changed 351 → 92, comment updated to reference the kernel scdefs.h.
2. **`APatch/app/src/main/cpp/uapi/scdefs.h`** — `__NR_supercall` for `__i386__` changed 351 → 92, comment updated.
3. **`APatch/app/src/main/java/me/bmax/apatch/util/DeviceInfoUtils.kt`** — added the missing `isJailbreakSupportedArch()` (true only on arm64-v8a, gates jailbreak off on x86) and a new `kpimgAssetName()` helper returning `kpimg-arm64`/`kpimg-x86_64`/`kpimg-x86` per `Build.SUPPORTED_ABIS`.
4. **`APatch/app/src/main/java/me/bmax/apatch/ui/viewmodel/PatchesViewModel.kt`** — `prepare()` now stages the per-arch kpimg asset (`kpimgAssetName()`) as `kpimg` in the patch dir, instead of always opening an asset literally named `kpimg` (which didn't match the per-arch download task names).
5. **`APatch/app/src/main/java/me/bmax/apatch/util/Version.kt`** — same per-arch kpimg asset staging in `getKpImg()`.
6. **`APatch/app/src/main/assets/util_functions.sh`** — rewrote the x86 branch of `find_boot_image()`:
   - 0) user-configurable override: `BOOTIMG_FILE` env var or `getvar BOOTIMG_FILE` (in-place, not command substitution — the old code's `$(getvar ...)` captured nothing).
   - 1) file-based discovery: `/sdcard/boot.img`, `/sdcard/Download/boot.img`, `/storage/emulated/0{,/Download}/boot.img`, `/data/local/tmp/boot.img`, `/data/media/0{,/Download}/boot.img`.
   - 2) already-mounted ESP/grub trees: `/boot/efi`, `/efi`, `/boot/grub`, `/boot` — parse `grub.cfg` `linux`/`linuxefi` lines with ESP-relative path resolution (the old code checked the raw relative path as absolute, which could never match), or pick up `boot.img`/`boot*.img`/`bzImage`/`kernel` files directly on the ESP.
   - 3) mount the ESP block device (`find_block ESP efi esp$SLOT`, vfat ro) and repeat the search inside, with the same grub-relative-path fix.
   - A/B slot logic at the top is unchanged (Android-only).
7. **`APatch/app/src/main/assets/boot_extract.sh`** — on `x86`/`x86_64` ABI, only `get_current_slot` (slot stays empty if the device has none); `get_next_slot` (which `exit 1`s on non-A/B) is only called on arm devices with `IS_INSTALL_NEXT_SLOT=true`.
8. **`APatch/app/src/main/assets/boot_patch.sh`** — fixed the flash condition operator precedence (`[ -b ] || [ -c ] && [ -f ]` → grouped) and added an explicit regular-file branch so a file-based target (x86) gets `flash_image new-boot.img <file>` (which overwrites in place via its `else` branch) instead of falling through silently.
9. **`APatch/app/src/main/assets/InstallAP.sh`** — picks `lib/<abi>/libkptools.so` from `ro.product.cpu.abilist`/`ro.product.cpu.abi` (fallback arm64-v8a) and the per-arch `assets/kpimg-{arm64,x86_64,x86}` asset, instead of hardcoded `lib/arm64-v8a/libkptools.so` + `assets/kpimg`.
10. **`APatch/app/src/main/assets/UninstallAP.sh`** — same per-ABI `libkptools.so` selection.
11. **`APatch/scripts/update_binary.sh`** — busybox extraction loop now tries `arm64-v8a`, `x86_64`, `x86` (was arm64-only).
12. **`APatch/app/build.gradle.kts`** — added the missing top-level `downloadFileRetry()` and `Project.registerDownloadTask()` helper definitions (called at lines ~185+ but previously undefined — pre-existing build break), plus `import org.gradle.api.GradleException`. Existing per-arch download tasks (kpimg-arm64/x86_64/x86 → assets, kptools-android{,-x86_64,-x86} → libs/<abi>/libkptools.so, apd cargo-ndk targets x86_64/i686) are unchanged and now consistent with the asset names the app actually opens.

## Asset naming contract (now consistent)

- build.gradle.kts downloads: `assets/kpimg-arm64`, `assets/kpimg-x86_64`, `assets/kpimg-x86`; `libs/{arm64-v8a,x86_64,x86}/libkptools.so`.
- App stages the per-ABI kpimg asset as `patchDir/kpimg` at runtime → `boot_patch.sh` always uses `./kpimg`.
- Recovery zip scripts pick `lib/<abi>/libkptools.so` and `assets/kpimg-<arch>` at runtime.

## Not changed (deliberately)

- `apd/assets/installer.sh` — recovery-zip installer for apd; its `find_block`/`api_level_arch_detect` already handle x86/x86_64 (`ARCH=x64/x86`). Boot discovery there is not used (it installs apd, not the kernel patch).
- Slot A/B / bootctl paths in `PatchesViewModel.kt` — Android-only, left as-is per plan.
- Jailbreak remains gated off on x86 (arm64-only GKI .ko assets).

## Build status

- `java`/`javac` 27 present; **`cargo`, `rustc`, and a working `gradle` are NOT installed** → no gradle or cargo build was attempted.
- Validation done instead: `busybox sh -n` passes on all 8 modified shell scripts; brace/paren balance verified in all modified .kt/.kts/.rs files; import for `kpimgAssetName` added in PatchesViewModel.kt; `GradleException` import added in build.gradle.kts.

## Untested (needs a device/emulator)

- x86_64/x86 Android device or Android-x86 VM: end-to-end patch flow via `boot_extract.sh` → file-based or ESP boot target discovery → `boot_patch.sh` → flash back to file/block.
- `find_boot_image` x86 fallbacks (sdcard boot.img, mounted /boot/efi grub.cfg parsing, ESP block mount) on a real Android-x86 install.
- `BOOTIMG_FILE` getvar override via `/data/adb/.magisk/config`.
- apd supercall on x86_64 (`syscall(76, ...)`) and x86 (`syscall(92, ...)`) against a patched kernel — the x86_32 kernel-side `supercall_install` is still a stub in `KernelPatch` (out of scope here).
- Full gradle APK build (needs Android SDK/NDK + cargo-ndk + git repo for versioning).
- Recovery-zip install path (InstallAP.sh/UninstallAP.sh) on x86.
