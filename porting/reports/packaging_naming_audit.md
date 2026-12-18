# Packaging / naming audit — dist assets vs APatch app expectations

**Date**: 2026-11-08 (audit run ~10:52 UTC)
**Scope**: read-only cross-check of `porting/scripts/package_release.sh` → `porting/dist/`
against the asset names the APatch app downloads/loads. Only two things were written:
this report, and an additive name-alias edit inside `porting/scripts/package_release.sh`
(see §7). No other file was touched.

> Note on freshness: while this audit was running, another agent re-ran
> `package_release.sh` (dist files now stamped 2026-11-08 09:07:56 UTC, previously
> 2026-11-04). §2 therefore describes the **current** dist; §6 also records the stale
> Nov-4 state observed at audit start.

---

## 1. Artifact names emitted by `porting/scripts/package_release.sh`

Source of truth: `ARTIFACTS` array + the `kptools*` glob (lines 28-51), then the
`kpimg-x86_64` alias added by this audit (lines ~64-76).

| Emitted name | Origin in `porting/build/` | Notes |
|---|---|---|
| `kpimg-x86` | `ARTIFACTS[0]` | Makefile `X86_TARGET=kpimg-x86` (ELF64 EM_X86_64 payload, `make x86`) |
| `kpimg-x86_32` | `ARTIFACTS[1]` | Makefile `X86_32_TARGET=kpimg-x86_32` (ELF32 EM_386, `make x86_32`) |
| `kptools-linux-x86_64` | `ARTIFACTS[2]` | canonical host patcher (cmake) |
| `kptools` | glob `kptools*` | generic cmake build |
| `kptools-x86port` | glob `kptools*` | **NEW** (built today via `build_x86port.sh`) — picked up automatically by the glob |
| `kptools-asan`, `kptools-test` | glob, then **skipped** by the `case` filter (line 47-49) | dev/debug builds intentionally excluded |
| `kpms/*.kpm` (all `porting/build/kpms/*.kpm`) | KPM dir loop (lines 66-77) | shipped under `kpms/`, mode 0644 |
| `MANIFEST.txt` | generated | size + sha256 per shipped file |
| `README.txt` | generated | usage text |
| `SIGNING.md` | generated | sign/verify instructions |
| `kpimg-x86_64` | **alias added by this audit** — byte-copy of `kpimg-x86` | matches the app's asset name (see §3/§7) |

So the script emits (today, after the audit edit): `kpimg-x86`, `kpimg-x86_64`,
`kpimg-x86_32`, `kptools-linux-x86_64`, `kptools`, `kptools-x86port`,
`kpms/demo-hello-x86_64.kpm`, `kpms/demo-hello-x86_32.kpm`, `MANIFEST.txt`,
`README.txt`, `SIGNING.md`.

## 2. Files actually present in `porting/dist/` (current, post re-run 2026-11-08 09:07 UTC)

```
kpimg-x86                 234344 B   sha256 835f8512...  (fresh rebuild, Nov 8 12:19 build)
kpimg-x86_32              500096 B   sha256 1deac214...
kptools-linux-x86_64    1233880 B   sha256 a54176ac...
kptools                   753888 B   sha256 d417f8b6...
kptools-x86port           792744 B   sha256 a82ed73d...  (NEW today)
kpms/demo-hello-x86_32.kpm   2948 B
kpms/demo-hello-x86_64.kpm   4160 B
MANIFEST.txt  README.txt  SIGNING.md
```

`MANIFEST.txt` (current) lists exactly the 7 files above — it is in sync with the
directory. **No `kpimg-x86_64` yet** — the alias was added to the *script* by this
audit after the 14:37 re-run, so it appears on the next run.

State at audit start (stale Nov-4 dist, for the record): `kpimg-x86` 238760 B,
`kpimg-x86_32` 502656 B, `kptools-linux-x86_64`, `kptools`, 2 kpms, MANIFEST/README/
SIGNING — i.e. **missing** the fresh `kpimg-x86` 234344 B rebuild and `kptools-x86port`.
The re-run fixed that; see §6.

## 3. Asset names the APatch app expects (per arch)

Sources: `APatch/app/build.gradle.kts` download tasks (lines 187-250),
`app/src/main/java/me/bmax/apatch/util/DeviceInfoUtils.kt` (`kpimgAssetName()`,
lines 61-68), `InstallAP.sh` (lines 37-57), `PatchesViewModel.kt:96-106`,
`Version.kt:61-64`, `APatchApp.kt:150`, `APatchCli.kt:35`.

| ABI (Android) | kpimg asset (in APK `assets/`) | release asset downloaded from upstream | kptools (`libs/<abi>/`) | compat kpatch (`libs/<abi>/`) |
|---|---|---|---|---|
| `arm64-v8a` | `kpimg-arm64` | `kpimg-android` | `libkptools.so` ← `kptools-android` | `libkpatch.so` ← `kpatch-android` (0.10.7) |
| `x86_64` | **`kpimg-x86_64`** | **`kpimg-x86_64`** | `libkptools.so` ← `kptools-android-x86_64` | `libkpatch.so` ← `kpatch-android-x86_64` |
| `x86` | `kpimg-x86` | `kpimg-x86` | `libkptools.so` ← `kptools-android-x86` | `libkpatch.so` ← `kpatch-android-x86` |

Key mapping logic:

```kotlin
// DeviceInfoUtils.kt:64-68
fun kpimgAssetName(): String = when (Build.SUPPORTED_ABIS.firstOrNull()) {
    "x86_64" -> "kpimg-x86_64"
    "x86"    -> "kpimg-x86"
    else     -> "kpimg-arm64"
}
```

The chosen asset is always **staged as `kpimg`** in the patch dir
(`PatchesViewModel.kt:105-107`, `Version.kt:62-64`), so `boot_patch.sh` / `boot_unpatch.sh`
reference a single name `kpimg` and `kptools` at runtime. `InstallAP.sh:48-57` maps
ABI→asset suffix itself: `arm64-v8a→arm64`, `x86_64→x86_64`, `x86→x86` and picks
`./assets/kpimg-$abi`.

Runtime libs: `APatchApp.kt:150` copies `nativeLibraryDir/libkptools.so` → `kptools`;
`APatchCli.kt:35` uses `nativeLibraryDir/libkpatch.so`. Jailbreak `.ko` assets are
arm64-only and gated off on x86 (`DeviceInfoUtils.kt:57-59`, `APatchCli.kt:388-392`).

## 4. Comparison table — arch → expected-by-app vs produced-by-packaging

The packaging bundle is a **host/Linux** bundle, not the APK asset set, so the
comparison is "which dist filename would you rename/copy to satisfy the app's
expectation":

| Arch | App expects (asset / release name) | Packaging ships | Match? |
|---|---|---|---|
| arm64-v8a | `kpimg-arm64` (= upstream `kpimg-android`) | not in scope of this port bundle (arm64 is upstream) | n/a |
| **x86_64** | **`kpimg-x86_64`** (asset) / `kpimg-x86_64` (release URL) | `kpimg-x86` (same ELF64 EM_X86_64 payload; Makefile name) — **was a MISMATCH** | **MISMATCH → fixed in script** (alias `kpimg-x86_64` now emitted, §7) |
| **x86 (32-bit)** | `kpimg-x86` (asset) — the app reuses the `kpimg-x86` name for the 32-bit ABI | `kpimg-x86` (x86_64 payload) **and** `kpimg-x86_32` (ELF32 EM_386 payload) | **AMBIGUOUS / MISMATCH**: app's `x86 → "kpimg-x86"` expects the *32-bit* payload under that name, but the dist's `kpimg-x86` is the 64-bit payload. The 32-bit payload is `kpimg-x86_32`, which the app never looks up. |
| x86_64 host tools | `kptools-android-x86_64` → `libs/x86_64/libkptools.so` (Android .so, not this bundle) | `kptools-linux-x86_64`, `kptools-x86port`, `kptools` (Linux ELF executables) | different artifact class (host vs Android); app never loads these names |
| compat kpatch | `kpatch-android{,-x86_64,-x86}` → `libkpatch.so` per ABI | not shipped (0.10.7 compat lib, Android-only) | n/a for this bundle |

### MISMATCHES flagged

1. **`kpimg-x86` vs `kpimg-x86_64` (x86_64 arch) — REAL, now fixed in the script.**
   The app (`DeviceInfoUtils.kt`, `build.gradle.kts`, `InstallAP.sh`) unambiguously
   wants the x86_64 payload named `kpimg-x86_64`. The port's Makefile/upstream CI
   name the identical ELF64 EM_X86_64 binary `kpimg-x86`
   (`KernelPatch/kernel/Makefile:22 X86_TARGET=kpimg-x86`;
   `KernelPatch/.github/workflows/build.yml:119` ships `kernel/kpimg-x86`).
   So a release built only from `make x86` would ship `kpimg-x86`, which the app's
   x86_64 download task (`.../releases/download/$ver/kpimg-x86_64`) would not match.
   **Fix applied (script-only, permitted)**: `package_release.sh` now also emits
   `kpimg-x86_64` as a byte-copy of `kpimg-x86`, so both names exist. The next
   `porting/dist` re-run will contain it; the 14:37 dist predates the edit.

2. **`kpimg-x86` 32-bit ambiguity — REAL, NOT fixed (would require app or Makefile
   change, out of the permitted script-only scope).**
   `DeviceInfoUtils.kt:66` maps Android ABI `x86` (32-bit) → asset `kpimg-x86`, and
   `build.gradle.kts:203` downloads release asset `kpimg-x86` for the x86 ABI. But in
   this port, `kpimg-x86` is the **x86_64** payload; the 32-bit payload is
   `kpimg-x86_32` (Makefile `X86_32_TARGET=kpimg-x86_32`). So on a 32-bit x86 device
   the app would load the x86_64 ELF as `kpimg-x86` — wrong architecture. Upstream
   has the same collision (`build.yml` ships a single `kpimg-x86` for both the x86
   and x86_64 Android ABIs, and the app's x86_64 task uses `kpimg-x86_64` which
   upstream does not produce at all). Resolving this needs either an app-side change
   (`x86 → "kpimg-x86_32"`) or shipping `kpimg-x86_32` as the release asset named
   `kpimg-x86` — **reported only**, not changed here.

3. **`kptools-*` names** — packaging ships Linux executables
   (`kptools-linux-x86_64`, `kptools-x86port`, `kptools`); the app expects Android
   shared libs named `kptools-android{,-x86_64,-x86}` installed as
   `libs/<abi>/libkptools.so`. Different artifact class (host patcher vs in-APK
   lib); not a naming bug in this bundle, but worth stating: **none of the dist
   `kptools-*` files is directly loadable by the app** — the app's kptools comes
   from the NDK build, not from `porting/dist`.

## 5. `porting/dist/README.txt` — binary names and supercall numbers (current state)

- Binary names referenced: `./kptools-linux-x86_64` (patch/unpatch/list),
  `-k kpimg-x86` (x86_64), `-k kpimg-x86_32` (32-bit), `-M kpms/demo-hello-*.kpm`.
  These are **correct for the dist layout** (they match the shipped filenames).
- Supercall numbers in current `dist/README.txt:51-53`:
  `x86_64: syscall(76, ...)`, `x86_32: syscall(92, ...)`,
  `(per-arch numbers in KernelPatch scdefs.h: arm64=45, x86_64=76, x86=92 (i386 __NR_truncate=92))`.
  **These are correct (76/92, not 351).** Verified against code:
  `KernelPatch/kernel/patch/include/uapi/scdefs.h`, `KernelPatch/user/uapi/scdefs.h`,
  `APatch/app/src/main/cpp/uapi/scdefs.h` (45/76/92), `APatch/apd/src/supercall.rs:28-35`
  (45/76/92). No `351` remains anywhere in `porting/dist/`. The earlier `351` was a
  wrong draft (i386 `sched_setattr`); another agent already fixed the doc files
  (see `porting/reports/doc_fix_351.md`) and the script's heredoc now also says 92.

## 6. Does the script include today's NEW artifacts? / staleness

- **Yes, structurally.** `package_release.sh` copies from `porting/build/`: the
  `ARTIFACTS` array plus a `kptools*` glob that auto-picks any `kptools-*` variant
  present (skipping only `kptools-asan`/`kptools-test`). So the fresh
  `porting/build/kpimg-x86` (234344 B, Nov 8 12:19) and `porting/build/kptools-x86port`
  (792744 B, Nov 8 12:18) **are** included on any run.
- The dist was **stale (Nov 4) at audit start** — it lacked both new artifacts and
  had the old `kpimg-x86` (238760 B, sha256 5834c0d0...). Another agent re-ran the
  script mid-audit; the **current dist (2026-11-08 09:07:56 UTC)** now contains
  `kpimg-x86` 234344 B (sha256 835f8512...) and `kptools-x86port` 792744 B, plus
  refreshed kpms — MANIFEST matches the directory.
- **One more re-run is still needed** after this audit's script edit, so that
  `porting/dist/kpimg-x86_64` (the app-compat alias) actually appears in dist and
  MANIFEST. Expected contents of that re-run:
  `kpimg-x86`, `kpimg-x86_64`, `kpimg-x86_32`, `kptools-linux-x86_64`, `kptools`,
  `kptools-x86port`, `kpms/demo-hello-x86_64.kpm`, `kpms/demo-hello-x86_32.kpm`,
  `MANIFEST.txt`, `README.txt`, `SIGNING.md`.

## 7. Change made by this audit (script-only, as permitted)

`porting/scripts/package_release.sh` only:

- After the copy loop, emit `kpimg-x86_64` as a byte-for-byte copy of `kpimg-x86`
  (the same ELF64 EM_X86_64 payload) and add it to the MANIFEST list, so the
  emitted name matches the app's x86_64 asset/release name `kpimg-x86_64`.
  (`bash -n` passes.)
- README.txt / SIGNING.md heredocs updated to mention `kpimg-x86_64` (and
  `kptools-x86port` in the per-file sign loops).

No other file was modified. The 32-bit `kpimg-x86`/`kpimg-x86_32` ambiguity
(mismatch #2) was **not** changed — fixing it requires touching the app
(`DeviceInfoUtils.kt`) or the Makefile, both outside the permitted scope.

## 8. Bottom line

- The packaging script and the current dist are internally consistent and now
  include today's fresh `kpimg-x86` (234344 B) and `kptools-x86port`.
- Main real mismatch: app x86_64 expects `kpimg-x86_64`, packaging shipped
  `kpimg-x86` → **aligned in the script** (alias `kpimg-x86_64` now emitted; needs
  one re-run to land in dist).
- Remaining unresolved mismatch: app 32-bit `x86` ABI maps to asset `kpimg-x86`,
  which in this port is the 64-bit payload; the 32-bit payload is `kpimg-x86_32`.
  Reported only.
- README.txt supercall numbers are correct (76/92); no 351 remains in dist.
