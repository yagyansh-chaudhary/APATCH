# APatch Android Build Status

**Updated:** 2026-12-15

## Verified

- Java 21, Gradle 9.3.1, Android SDK 36, build tools 36.1.0, CMake 3.31.6,
  NDK 29.0.14206865, Rust GNU host, and cargo-ndk are installed.
- `apd` release binaries build for `aarch64-linux-android` and
  `x86_64-linux-android`.
- `KernelPatch/tools/build/android-x86_64/kptools` builds as an Android x86_64
  PIE executable. Vendored zstd and the in-process repack path are boot-tested
  through the native build.
- Gradle `stageKpimgX86_64`, `stageKptoolsX86_64`, and `mergeScripts` pass.
- The C++ supercall ABI test passes under QEMU with matching packed values.
- Manager packaging now includes the restored `jniLibs` source directory and
  `preBuild` dependencies. Missing-Git, missing-import, and inverted jailbreak
  gate defects have been corrected.
- The manager intentionally ships **arm64-v8a + x86_64 only**; x86_32 is not a
  supported runtime.

## Verified debug APK

- `assembleDebug` succeeds.
- Package: `me.bmax.apatch`, versionCode 11224, minSdk 26, target/compile SDK 36.
- Both `arm64-v8a` and `x86_64` contain `libapd.so`, `libapjni.so`,
  `libkptools.so`, `libbusybox.so`, and `libbootctl.so`.
- `assets/kpimg-arm64`, `assets/kpimg-x86_64`, all expected jailbreak KO files,
  and `META-INF/com/google/android/update-binary` plus `updater-script` are present.
- No unsupported 32-bit x86 ABI directory is packaged.
- Output: `APATCH/app/build/outputs/apk/debug/APatch_11224_x86-port_port-x86-x86_64-debug.apk`.

## Verified release APK

- `assembleRelease` succeeds and contains the same required ABI assets/tools.
- Output: `APATCH/app/build/outputs/apk/release/APatch_11224_x86-port_port-x86-x86_64-release.apk`.
- Size: 10,248,608 bytes.
- SHA-256: `F9BD3620A55A3692C97F5A0B315A5835C7A32F9B4C0E7C3429ADD57062454E05`.
- APK Signature Scheme v2 verification passes with one signer. The certificate is
  **Android Debug**, so this is a debug-signed build, not a production release.

## Pending / not yet proven

- Signing with a production key and the target signature policy.
- Installation and runtime on an Android-x86 device or emulator.
- Android recovery install/uninstall, boot-image flashing, and apd startup.
- CI execution (current checkout-independent asset staging is implemented but
  has not been run by the hosted workflow).

## Rebuild

From `APATCH/`, with Java 21, the SDK/NDK, Rust targets, and cargo-ndk installed:

```powershell
$env:ANDROID_HOME = "<workspace>\porting\toolchain\android-sdk"
$env:ANDROID_SDK_ROOT = $env:ANDROID_HOME
$env:ANDROID_NDK_HOME = "$env:ANDROID_HOME\ndk\29.0.14206865"
$env:ANDROID_NDK_ROOT = $env:ANDROID_NDK_HOME
$env:CARGO_NDK_ANDROID_PLATFORM = "26"
.\gradlew.bat assembleDebug
```

`stageKpimgX86_64` and `stageKptoolsX86_64` prefer fresh sibling build outputs,
then the release snapshot, then the already staged checkout files.

Do not infer device readiness from successful host compilation alone.
