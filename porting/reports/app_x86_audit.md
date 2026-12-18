# READ-ONLY audit — APatch app-side x86 port (verified against source)

**Date**: 2026-11-08
**Auditor**: read-only pass over `/home/yash/Downloads/APATCH/APatch/` (no files edited; this report is the only file written, as requested).
**Claims audited**: `porting/reports/phase5_app_x86.md` and `porting/reports/phase5_app_changes.md`.

## 1. app/build.gradle.kts — ABI filters, download tasks, cargo-ndk targets — CONFIRMED

`/home/yash/Downloads/APATCH/APatch/app/build.gradle.kts`:

- Line 151: `ndk.abiFilters.addAll(arrayOf("arm64-v8a", "x86_64", "x86"))` (packaging)
- Line 157: `abiFilters("arm64-v8a", "x86_64", "x86")` (cmake externalNativeBuild)
- Lines 187-206: `downloadKpimgArm64` / `downloadKpimgX86_64` / `downloadKpimgX86` → `src/main/assets/kpimg-arm64` / `kpimg-x86_64` / `kpimg-x86` from `.../releases/download/$kernelPatchVersion/kpimg-android{,-x86_64,-x86}`
- Lines 208-227: `downloadKptoolsArm64` / `downloadKptoolsX86_64` / `downloadKptoolsX86` → `libs/{arm64-v8a,x86_64,x86}/libkptools.so` (`kptools-android{,-x86_64,-x86}`)
- Lines 238-250: compat `kpatch-android{,-x86_64,-x86}` (0.10.7) per arch
- Line 291: `args("ndk", "-t", "arm64-v8a,x86_64,x86", "build", "--release")`; lines 295-314: `buildApdArm64` (aarch64-linux-android), `buildApdX86_64` (x86_64-linux-android), `buildApdX86` (i686-linux-android) → `libs/<abi>/libapd.so`
- Helper definitions `downloadFileRetry()` (lines 40-56) and `Project.registerDownloadTask()` (lines 61-72) are present with `import org.gradle.api.GradleException` (line 4); `compileSdk = androidCompileSdkVersion` at line 93; cmake `path = file(...)` / `version = "3.22.1"` at lines 181-182 — the drive-by build fixes claimed in phase5_app_x86.md are all present.
- Root `/home/yash/Downloads/APATCH/APatch/build.gradle.kts:11`: `kernelPatchVersion = "0.13.9"`, matching `KernelPatch/version` (`MAJOR 0 / MINOR 13 / PATCH 9`) and `app/src/main/cpp/version` (PATCH 9) and `apd/src/supercall.rs:16-18` (0/13/9). Version alignment CONFIRMED.

## 2. Arch gate — CONFIRMED, accepts x86_64/x86

`/home/yash/Downloads/APATCH/APatch/app/src/main/java/me/bmax/apatch/APatchApp.kt:294-301`:

```kotlin
val supportedAbis = setOf("arm64-v8a", "x86_64", "x86")
val isSupported = Build.SUPPORTED_ABIS.any { supportedAbis.contains(it) }
if (!isSupported) {
    Toast.makeText(applicationContext, "Unsupported architecture!", Toast.LENGTH_LONG)
        .show()
    Thread.sleep(5000)
    exitProcess(0)
}
```

x86_64 and x86 are accepted; only other ABIs (e.g. armeabi-v7a-only) are blocked.

## 3. Supercall number per arch — CONFIRMED: 45 / 76 / 92; no 351 in code

- `APatch/apd/src/supercall.rs:28-35`: `#[cfg(target_arch = "aarch64")] const __NR_SUPERCALL: c_long = 45;` / `x86_64 → 76` / `"x86" → 92`. All `syscall(__NR_SUPERCALL, ...)` call sites (lines 65, 79, 100, 136, 149, 163, 175, 187) use the constant; no hardcoded 45/76/92/351 at call sites.
- `APatch/app/src/main/cpp/uapi/scdefs.h:26-33`: `__aarch64__ → 45`, `__x86_64__ → 76`, `__i386__ → 92`; `#else → 45` fallback (benign: ABI filters restrict to the three archs; noted as an observation, not a bug).
- `APatch/app/src/main/cpp/supercall.h` uses `syscall(__NR_supercall, ...)` everywhere (e.g. lines 35, 62, 407, 426).
- Engine copies match: `KernelPatch/kernel/patch/include/uapi/scdefs.h:34-39` and `KernelPatch/user/uapi/scdefs.h:34-39` = 45/76/92 with `#error` on unknown arch. Cross-checked against vendored `KernelPatch/kernel/linux/include/uapi/asm-x86_32/unistd.h` (`__NR_truncate 92`).
- **351 search**: inside `APatch/` the only occurrences are explanatory comments — `apd/src/supercall.rs:27` and `app/src/main/cpp/uapi/scdefs.h:25` (both say "sched_setattr=351", i.e. documents why 351 is wrong). No code uses 351. Outside `APatch/`, stale "x86=351" remains in docs only: `porting/PORTING_PLAN.md:209`, `porting/PORT_REPORT.md:44`, `porting/dist/README.txt:52-53` (PORT_REPORT.md:174 and :223 mention 351 only to flag it as wrong). No code change needed for these; they are doc-only corrections.

## 4. Boot-image discovery for x86 — CONFIRMED

`APatch/app/src/main/assets/util_functions.sh:240-332` `find_boot_image()`: Android block/fstab paths first (lines 241-250, unchanged A/B logic), then on x86:

- 0) `BOOTIMG_FILE` override via env/`getvar` (lines 254-265, in-place getvar, correct)
- 1) file-based: `/sdcard/boot.img`, `/sdcard/Download/boot.img`, `/storage/emulated/0{,/Download}/boot.img`, `/data/local/tmp/boot.img`, `/data/media/0{,/Download}/boot.img` (lines 266-276)
- 2) mounted ESP/grub trees `/boot/efi /efi /boot/grub /boot` with `grub.cfg` `linux`/`linuxefi` parsing, ESP-relative path resolution (lines 280-301), direct `boot.img`/`boot*.img`/`bzImage`/`kernel` files (line 296)
- 3) ESP block mount via `find_block ESP efi esp$SLOT`, vfat ro, repeat search (lines 303-330)

Supporting changes verified:

- `boot_extract.sh:13-21`: on `x86`/`x86_64` only `get_current_slot` runs (slot stays empty on non-A/B — `get_current_slot` at util_functions.sh:203-216 never exits), so `find_boot_image`'s slot lines are skipped; `get_next_slot` (which `exit 1`s, lines 230-231) only runs on arm when `IS_INSTALL_NEXT_SLOT=true`.
- `boot_patch.sh:98-117`: grouped `-b || -c` test plus explicit `[ -f "$BOOTIMAGE" ]` branch → `flash_image new-boot.img <file>`; `flash_image`'s else branch (util_functions.sh:353-356) overwrites regular files in place.
- `boot_unpatch.sh` flashes via `flash_image` too, whose file fallback covers x86 targets.
- `api_level_arch_detect()` (util_functions.sh:525-546) already maps x86/x86_64.
- All 6 app asset scripts + 2 scripts in `APatch/scripts/` pass `bash -n` (re-run in this audit).

## 5. Jailbreak gating — CONFIRMED disabled on x86

- `DeviceInfoUtils.kt:57-59`: `fun isJailbreakSupportedArch(): Boolean = Build.SUPPORTED_ABIS.firstOrNull() == "arm64-v8a"`
- `APatchCli.kt:388-392`: `installJailbreak()` returns false with a log on non-arm64.
- UI gates: `Home.kt:492`, `InstallModeSelect.kt:105`, `Patches.kt:105` all require `isJailbreakSupportedArch()`.
- The `.ko` assets are arm64-only by construction: `downloadJailbreakKo` (build.gradle.kts:259-275) downloads `${kmi}_kernelpatch.ko` (upstream release has arm64 GKI .ko only); assets dir currently contains no `.ko` (they are build-time downloads, gitignored). `apd/src/late_load.rs` loads `/data/adb/ap/{kmi}_kernelpatch.ko` via `insmod` — reachable only through the arm64-gated path.

## 6. apd (Rust daemon) — CONFIRMED

- Per-arch `__NR_SUPERCALL` (45/76/92) as above; `ver_and_cmd()` (supercall.rs:54-57) encodes engine version 0.13.9 — matches engine.
- `apd.rs:174-179`: `getpwnam` cast handled for aarch64 (`*const c_char`) vs x86_64/x86 (`*const i8`).
- `insmod.rs:67-69`: `Elf::parse` via goblin with **no e_machine/EM_AARCH64 gate**, so x86_64/i686 `.ko`/KPM ELFs load fine; relocation via `/proc/kallsyms` + `init_module` is arch-agnostic.
- `event.rs:36`: `utils::run_command("truncate", ...)` — this is the apd CLI subcommand (apd is symlinked as `truncate`); the kernel-side supercall hook rides the per-arch truncate NR, so it works on x86 once the x86 kernel side is patched. No `SUPERCMD` identifier exists in apd; command IDs are `SUPERCALL_*` constants in supercall.rs:36-43 and scdefs.h.
- Greps of `apd/src/{utils,module,magica,package,...}.rs`: no arch/EM_*/arm64 assumptions. apd performs no boot-image patching itself — boot patching is done by the shell assets via `kptools unpack/-p/repack` (`boot_patch.sh:46,75,85`), with the per-ABI `libkptools.so` copied from `nativeLibraryDir` (`APatchApp.kt:150`), so the right kptools runs on x86; kpimg is per-arch (`kpimgAssetName()`, staged as `kpimg` in `PatchesViewModel.kt:106` and `Version.kt:63`).

## 7. Remaining arm64-only assumptions — inventory

Grep for `arm64|aarch64|v8a` across `app/src`, `apd/src`, `scripts/`:

- All remaining hits are either (a) the intentional jailbreak gate (item 5), (b) per-arch asset-name maps that include x86 (`kpimgAssetName()` DeviceInfoUtils.kt:64-68), (c) `api_level_arch_detect` x86 branches, (d) comments, or (e) the recovery-zip scripts' **fallback default** `KPTOOLS=./lib/arm64-v8a/libkptools.so` (`InstallAP.sh:39`, `UninstallAP.sh:28`) — immediately overridden by the abilist loop at `InstallAP.sh:40-45` / `UninstallAP.sh:29-34`, so not a bug on x86.
- `update_binary.sh:10`: busybox loop tries `arm64-v8a`, `x86_64`, `x86` — OK.
- CMakeLists.txt / apjni.cpp: no arch-specific code.

## 8. CI — CONFIRMED

`.github/workflows/build.yml:62-65`: `rustup target install aarch64-linux-android` plus `rustup target install x86_64-linux-android i686-linux-android` (lines 63-65 with x86-port comment). Single universal `assembleDebug assembleRelease` (line ~80) matches the all-ABI abiFilters, so no per-arch APK matrix needed.

## CONFIRMED-done items (with evidence)

1. ABI filters include x86_64 + x86 (packaging + cmake) — build.gradle.kts:151,157
2. Per-arch kpimg/kptools/kpatch download tasks — build.gradle.kts:187-250
3. cargo-ndk targets arm64-v8a,x86_64,x86 + per-arch libapd.so copy tasks — build.gradle.kts:289-314
4. Arch gate accepts x86_64/x86 — APatchApp.kt:294-301
5. Supercall NR per arch = 45/76/92 in apd (supercall.rs:28-35), app JNI (uapi/scdefs.h:26-33), engine (kernel scdefs.h:34-39, user scdefs.h:34-39); 351 nowhere in code
6. x86 boot discovery: BOOTIMG_FILE override, sdcard/storage file targets, mounted ESP/grub + grub.cfg parsing, ESP block mount — util_functions.sh:240-332; slot logic x86-safe — boot_extract.sh:13-21; file-target write-back — boot_patch.sh:98-117 + util_functions.sh:353-356
7. Jailbreak gated off on non-arm64 (app layer + UI) — DeviceInfoUtils.kt:57-59, APatchCli.kt:388-392, Home.kt:492, InstallModeSelect.kt:105, Patches.kt:105
8. Per-arch kpimg staging and per-ABI kptools selection at runtime — DeviceInfoUtils.kt:64-68, PatchesViewModel.kt:106, Version.kt:63, APatchApp.kt:150, InstallAP.sh:37-57, UninstallAP.sh:27-34, update_binary.sh:10
9. apd per-arch supercall + getpwnam cast; no ELF e_machine gate in insmod — supercall.rs:28-35, apd.rs:174-179, insmod.rs:67-69
10. Version alignment 0.13.9 across gradle/cpp/apd/engine — build.gradle.kts:11, cpp/version, supercall.rs:16-18, KernelPatch/version
11. CI rustup targets x86_64-linux-android + i686-linux-android — build.yml:62-65
12. All shell assets pass `bash -n` (re-verified in this audit)

## Remaining gaps (need code changes)

1. **Recovery-zip install path is still Android-partition-only on x86.** `InstallAP.sh:59-91` and `UninstallAP.sh:36-58` acquire and flash the boot image exclusively via `dd if=/dev/block/by-name/boot$slot` / `dd ... of=/dev/block/by-name/boot$slot`. On an Android-x86 install there is no `by-name/boot`, so the Magisk-recovery zip flow fails on x86 even though the in-app flow (boot_extract/boot_patch) handles file/ESP targets. Fix would be to reuse the `find_boot_image`/file-target logic in these two scripts (or source util_functions.sh). The app-side flow does NOT have this gap.
2. **Stale "x86=351" strings in docs outside APatch/** (no code impact, listed per instructions): `porting/PORTING_PLAN.md:209`, `porting/PORT_REPORT.md:44`, `porting/dist/README.txt:52-53`.

## Verification limits of this audit

- Read-only static review + greps + `bash -n`; no Android SDK/NDK, cargo, or gradle on this host, so Kotlin compile and `cargo check` were NOT run (same limitation the phase-5 reports declared). All claims above were verified by direct source inspection, not by build.
- On-device x86_64 Android-x86 test of `find_boot_image` fallbacks (sdcard file, mounted ESP, ESP block mount, grub.cfg) remains open — code is present and syntax-valid but unexercised on real x86 hardware.

**Bottom line**: every app-side x86 item claimed in phase5_app_x86.md / phase5_app_changes.md is present in the source and correct, including the 92 (not 351) supercall number. The only real code gap is the recovery-zip scripts (InstallAP.sh / UninstallAP.sh) still assuming a `/dev/block/by-name/boot` partition on x86.
