# Phase 5 — App-side x86 port: arch gate, version alignment, boot-image discovery, apd supercall, CI

**Date**: 2026-11-04
**Scope**: `APatch/` tree only (`app/`, `apd/`, root `build.gradle.kts`, `.github/workflows/`). `KernelPatch/` and `porting/` (except this report) untouched.
**Closes**: `porting/PORT_REPORT.md` §6 item 9 and the unchecked Phase-5 boxes in `porting/PORTING_PLAN.md`.

## Supercall number correction (coordinator directive, applied first)

The task brief said i386/x86_32 = 351. That is **wrong**: 351 on i386 is near
`sched_setattr` (which is 350 in the vendored table), not `truncate`. The
authoritative vendored uapi header
`KernelPatch/kernel/linux/include/uapi/asm-x86_32/unistd.h` says
`#define __NR_truncate 92`. The canonical engine header
`KernelPatch/kernel/patch/include/uapi/scdefs.h` already uses **i386 = 92** and
notes 351 was an earlier wrong draft. All APatch-side copies now use:

- arm64 (`__aarch64__`) = **45** (asm-generic `__NR_truncate`)
- x86_64 = **76** (`syscall_64.tbl`: 76 = truncate)
- i386 (`__i386__` / `target_arch = "x86"`) = **92** (`asm/unistd_32.h` `__NR_truncate`)

The stale "x86=351" claims remain only in the historical docs `PROGRESS.md`
and `porting/PORT_REPORT.md` (out of scope for this workstream — APatch/ only).

## Item 1 — Arch gate (accept x86_64 / x86)

**Already in place before this session** (verified by review):

- `APatch/app/src/main/java/me/bmax/apatch/APatchApp.kt:294-301` —
  `val supportedAbis = setOf("arm64-v8a", "x86_64", "x86")`;
  `Build.SUPPORTED_ABIS.any { supportedAbis.contains(it) }`, else toast + exit.
- `APatch/app/src/main/java/me/bmax/apatch/util/DeviceInfoUtils.kt:57-59` —
  `isJailbreakSupportedArch()` = arm64-v8a only (jailbreak .ko assets are arm64).
- `APatch/app/src/main/java/me/bmax/apatch/util/DeviceInfoUtils.kt:64-68` —
  `kpimgAssetName()` maps ABI → `kpimg-x86_64` / `kpimg-x86` / `kpimg-arm64`.
- `APatch/app/src/main/java/me/bmax/apatch/util/APatchCli.kt:388-392` —
  `installJailbreak()` refuses non-arm64 via `isJailbreakSupportedArch()`.
- `APatch/app/build.gradle.kts:145-158` — `ndk.abiFilters` =
  `arm64-v8a, x86_64, x86` for both packaging and cmake.

No arm64-only gate remained in Kotlin/JNI; nothing to change. **Verified by review only** (see Build status).

## Item 2 — Version alignment with engine 0.13.9

Engine version is `KernelPatch/version`: `MAJOR 0 / MINOR 13 / PATCH 9` (0.13.9).
Changed:

| File | Line | Change |
|---|---|---|
| `APatch/build.gradle.kts` | 11 | `kernelPatchVersion` `"0.13.3"` → `"0.13.9"` + comment. Drives `buildConfigField("buildKPV")` (`app/build.gradle.kts:160`) and all per-arch asset download URLs. |
| `APatch/app/src/main/cpp/version` | 1-3 | `PATCH 2` → `PATCH 9` (jni `supercall.h` `ver_and_cmd` MAJOR/MINOR/PATCH). |
| `APatch/apd/src/supercall.rs` | 14-18 | `MAJOR/MINOR/PATCH` `0/11/1` → `0/13/9` + comment (apd embedded engine version used in `ver_and_cmd`). |

Decision: align the app to the ported engine version (0.13.9) rather than
downgrade the engine to the app's old strings, because the per-arch x86
kpimg/kptools artifacts only exist at the ported release tag. `apd`'s
`VERSION_CODE`/`VERSION_NAME` are git-derived (`apd/build.rs`) and represent
the manager/apd revision, not the engine version — left unchanged.

## Item 3 — x86 boot-image discovery (`util_functions.sh`)

**Already implemented in a prior session** (see `porting/reports/phase5_app_changes.md`):

- `APatch/app/src/main/assets/util_functions.sh:240-332` `find_boot_image()`:
  Android block/fstab paths first (unchanged), then x86 fallbacks:
  0) `BOOTIMG_FILE` env/getvar override (user-picked file);
  1) file-based: `/sdcard/boot.img`, `/sdcard/Download/boot.img`,
     `/storage/emulated/0{,/Download}/boot.img`, `/data/local/tmp/boot.img`,
     `/data/media/0{,/Download}/boot.img`;
  2) mounted ESP/grub trees `/boot/efi`, `/efi`, `/boot/grub`, `/boot` —
     `grub.cfg` `linux`/`linuxefi` parsing with ESP-relative resolution, or
     direct `boot.img`/`boot*.img`/`bzImage`/`kernel` files;
  3) mount ESP block (`find_block ESP efi esp$SLOT`, vfat ro) and repeat.
- `boot_extract.sh:9-17`: on `x86`/`x86_64` ABI only `get_current_slot` runs
  (slot stays empty on non-A/B), so `find_boot_image`'s slot lines are skipped
  and file targets are used. A/B logic untouched for arm.
- `boot_patch.sh:101-111`: grouped `-b || -c` test plus explicit regular-file
  branch → `flash_image new-boot.img <file>` writes back in place
  (`flash_image` else-branch, `util_functions.sh:353-356`).

This session re-verified: `bash -n` passes on all 8 asset scripts.
**Verified by shell syntax check + review only** (no x86 device available).

## Item 4 — apd per-arch supercall + utils/module review

- `APatch/apd/src/supercall.rs:20-33` — `__NR_SUPERCALL` via
  `#[cfg(target_arch)]`: aarch64=45, x86_64=76, x86=**92** (was already 92;
  confirmed against vendored `asm-x86_32/unistd.h`). All `libc::syscall`
  call sites use this constant — no hardcoded 45 anywhere.
- `APatch/apd/src/apd.rs:174-179` — per-arch `getpwnam` cast already handles
  x86 (`*const i8`).
- `apd/src/insmod.rs:69` — `Elf::parse` via goblin; **no EM_AARCH64/e_machine
  gate exists**, so x86_64/i686 `.ko`/KPM ELFs are accepted by the loader
  already. Nothing to change.
- `apd/src/utils.rs`, `apd/src/module.rs` — grepped: no arch/EM_* assumptions.
- Jailbreak (`late_load.rs` / `installJailbreak`) stays arm64-gated at the app
  layer (`DeviceInfoUtils.kt:57`), consistent with arm64-only GKI .ko assets.

**Verified by review only** — `cargo`/`rustc` are NOT installed on this host
(see Build status), so `cargo check` could not be run.

## Item 5 — scdefs.h parity

Three copies compared against `KernelPatch/kernel/patch/include/uapi/scdefs.h`:

| Copy | arm64 | x86_64 | i386 | Verdict |
|---|---|---|---|---|
| `KernelPatch/kernel/patch/include/uapi/scdefs.h` (canonical) | 45 | 76 | 92 | reference |
| `KernelPatch/user/uapi/scdefs.h` | 45 | 76 | 92 | match |
| `APatch/app/src/main/cpp/uapi/scdefs.h` | 45 | 76 | 92 | match (its `#else` fallback is 45 = arm64 default; on any non-listed arch the kernel header `#error`s, the app header falls back — acceptable for an Android-only build where ABI filters restrict to the three) |

All `SUPERCALL_*` command IDs also match across copies (spot-checked SU/KPM/KSTORAGE ranges). **Verified by diff/review.**

## Item 6 — CI arch matrix

`APatch/.github/workflows/build.yml` builds a universal APK (abiFilters
include all three ABIs; single `assembleDebug assembleRelease`), so no
per-arch APK matrix is needed. The one real gap was missing rust targets for
the apd cargo-ndk step:

- `.github/workflows/build.yml:62-65` — added
  `rustup target install x86_64-linux-android i686-linux-android` after the
  existing `aarch64-linux-android` line (matches `cargo ndk -t arm64-v8a,x86_64,x86`
  in `app/build.gradle.kts`).

**Verified by review only.**

## Drive-by build fixes (needed to get gradle configuration to run at all)

- `APatch/app/build.gradle.kts:93` — added `compileSdk = androidCompileSdkVersion`
  (AGP 9 requires explicit compileSdk; `androidCompileSdkVersion` was read but unused).
- `APatch/app/build.gradle.kts:178-183` — `externalNativeBuild.cmake`:
  `path(...)`/`version(...)` → `path = file(...)` / `version = "3.22.1"`
  (Kotlin DSL property syntax; the invoke form failed script compilation on
  Gradle 9.3.1).

## Build / verification status

- **Gradle**: wrapper 9.3.1 present and launches. `:app:compileDebugKotlin`
  was driven past settings/plugin resolution (needed a git repo at
  `APATCH PORT/` root — I ran `git init` + one checkpoint commit there so the
  `git rev-list`/`rev-parse` version functions in `build.gradle.kts` work) and
  past the two script-compilation errors above, but **cannot complete on this
  host**: the Android SDK is not actually installed (`/c/android-sdk` and
  `/c/platform-tools` are on PATH but the directories do not exist; no
  `cmdline-tools`/`build-tools` anywhere under `/c/Users`). Last failure is
  exactly "SDK location not found". Dependency cache is ~2 MB, so a full
  compile would also need large network downloads. **Kotlin compile: NOT verified — static review only.**
- **apd / cargo**: `cargo`/`rustc` not installed; `cargo check` not possible.
  **Rust changes verified by review only** (the edits are constant-value and
  comment changes plus per-arch `cfg` blocks already present).
- **Shell**: `bash -n` passes on all scripts in `app/src/main/assets/`.
- **scdefs parity**: verified by direct file comparison (above).

## Remaining / blocked

- Full `:app:compileDebugKotlin` (and NDK cmake build of `libapd`/jni) needs a
  machine with the Android SDK + NDK installed and network access for
  dependency resolution.
- `cargo check` for `apd` needs rust installed.
- On-device x86_64 Android-x86 test of `find_boot_image` fallbacks (sdcard
  file, mounted ESP, ESP block mount, grub.cfg parsing) still open.
- Stale "x86=351" strings in `PROGRESS.md` / `porting/PORT_REPORT.md` should be
  corrected to 92 in a docs pass (outside the APatch/ scope of this task).
