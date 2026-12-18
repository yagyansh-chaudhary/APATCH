# Debug APK Verification

**Date:** 2026-12-15
**Result:** PASS (build and content inspection; not an on-device test)

## Output

`APATCH/app/build/outputs/apk/debug/APatch_11224_x86-port_port-x86-x86_64-debug.apk`

- Size: 31,209,731 bytes
- SHA-256: `EC3CE8FED9D302C8422522AC0DBDD235C08ED309E6CA3A3A1AD0AA5FEF424C77`
- Package: `me.bmax.apatch`
- versionCode: 11224
- versionName: `x86-port`
- minSdk: 26; targetSdk/compileSdk: 36

## Required contents verified

| Content | arm64-v8a | x86_64 |
|---|---:|---:|
| `libapd.so` | yes | yes |
| `libapjni.so` | yes | yes |
| `libkptools.so` | yes | yes |
| `libbusybox.so` | yes | yes |
| `libbootctl.so` | yes | yes |

Also present:

- `assets/kpimg-arm64`
- `assets/kpimg-x86_64`
- expected `assets/android*_kernelpatch.ko` files
- `META-INF/com/google/android/update-binary`
- `META-INF/com/google/android/updater-script`

There is no `lib/x86/` directory. The 32-bit runtime is not advertised as
supported.

## Source of native tools

The APatch x86_64 apd, apjni, and kptools binaries were built from this
workspace. The unchanged upstream busybox and bootctl binaries were restored
from official APatch/Magisk APKs; the APatch and Magisk arm64 busybox files have
matching hashes.

## Release APK

`APATCH/app/build/outputs/apk/release/APatch_11224_x86-port_port-x86-x86_64-release.apk`

- Size: 10,248,608 bytes
- SHA-256: `F9BD3620A55A3692C97F5A0B315A5835C7A32F9B4C0E7C3429ADD57062454E05`
- The same required ABI assets and native tools are present.
- APK Signature Scheme v2 verification passes with one signer.
- Signer certificate: **Android Debug**. This is not a production-signed release.

## Limitations

These checks verify assembly, contents, and the debug-certificate signature only.
They do not verify production signing, installation, Android-x86 boot,
patching/flashing, recovery, or apd startup on a physical device or emulator.
