# Phase 6 — Packaging & Docs: file list

Date: 2026-10-30. Documentation/scripting only — no source under
`KernelPatch/kernel`, `KernelPatch/tools`, or `APatch/` was modified.

## Files created

| File | Purpose |
|---|---|
| `porting/PORT_REPORT.md` | Final port report (canonical): scope, phase→status→evidence table, x86_64 boot contract, build/patch instructions, open items, design decisions. All claims sourced from `PROGRESS.md` / `porting/PORTING_PLAN.md`. |
| `porting/scripts/package_release.sh` | Executable script that assembles a release layout (`porting/dist/` by default, or `$1`): copies `kpimg-x86`, `kpimg-x86_32`, `kptools-linux-x86_64` + any other non-dev `kptools-*` variants from `porting/build/`, writes `MANIFEST.txt` (size + sha256) and `README.txt` (usage). |
| `porting/dist/` (output of the script, run once) | `kpimg-x86`, `kpimg-x86_32`, `kptools-linux-x86_64`, `kptools`, `MANIFEST.txt`, `README.txt` |
| `porting/reports/phase6_docs.md` | This file. |

## Files modified

| File | Change |
|---|---|
| `porting/PORTING_PLAN.md` | Checked off items PROGRESS.md marks done: Phase 2 (`patch_config_t` fill via `fillin_patch_config()`/`analyze_kallsym_info()`, extras support via `inject_x86_kpimg_with_extra()` + `patch_update_x86` fix, `kpm.c` EM_X86_64); Phase 3 (full runtime wired — `kernel/x86/patch.c` chain, items 2 and 5 of the continuation list); Phase 4 marked done per PROGRESS.md x86_32 section (32-bit boot test left unchecked); Phase 5 gradle items (ABI filters/downloads/cargo-ndk, per-arch supercall constants, jailbreak gated off); Phase 6 marked done. Unverified items left unchecked. |
| `PROGRESS.md` | Added a top section pointing to `porting/PORT_REPORT.md` as the canonical report; last-updated date bumped to 2026-10-30. |
| `KernelPatch/README.md` | Added a short "x86_64 / x86_32 support (port branch)" note next to the "Currently only supports arm64 architecture" line. |
| `KernelPatch/doc/en/inline-hook.md` | Port-branch note after the ARM64 intro line; "ARM64-only" note qualified with the port branch. |
| `KernelPatch/doc/en/build.md` | Port-branch note with `make x86` / `make x86_32` build commands after the arm64 kpimg build block. |
| `KernelPatch/doc/en/module.md` | Port-branch note on EM_X86_64 / EM_386 KPM support after the ARM64 KPM build block. |
| `KernelPatch/doc/zh-CN/inline-hook.md` | Same notes as en/inline-hook.md, in Chinese. |
| `KernelPatch/doc/zh-CN/build.md` | Same note as en/build.md, in Chinese. |
| `KernelPatch/doc/zh-CN/module.md` | Same note as en/module.md, in Chinese. |

## Verification performed

- `porting/scripts/package_release.sh` run once with output dir
  `/home/yash/Downloads/APATCH PORT/porting/dist` — shipped 4 artifacts
  (`kpimg-x86`, `kpimg-x86_32`, `kptools-linux-x86_64`, `kptools`).
- `MANIFEST.txt` sha256 entries verified with `sha256sum -c` — all 4 files `OK`.
- The bzImage in `porting/build/` was treated as untrusted data: never executed,
  only referenced by path in docs; it is not copied into the release.
