# Bliss Zenith 6.9.9 — v6 Acceptance Results

**Date:** 2026-12-18
**Target input SHA-256:** `400065f7a331d111e3928bd00a195a8f5420b73ec630045aab5532c1e3a0415c`
**Environment:** Ubuntu 24.04, QEMU 8.2.2 TCG, `-cpu max`, KASLR enabled unless noted.

## Results

| Test | Image / evidence | Result |
|---|---|---|
| Stock control | `apatch-validation/logs/bliss-zenith-stock-cpu-max-boot.log` on original machine | PASS to userspace, clean power-down |
| Stock full-harness negative control | `bliss-stock-full-harness-negative-control.log` | PASS: HELLO returns `ENOENT`, expected failure marker |
| Unmodified repack negative control | `bliss-repacked-stock-full-harness.log` | PASS: same stock behavior |
| Static patched geometry | `bliss-zenith-v6-static-validation.log` | PASS, including ordered decompressor-copy simulation |
| Patched base image | `bliss-zenith-v6-kpm-su.log` | PASS: 538 relocations, patch done, HELLO, SU uid/euid 1234, runtime KPM with `qemu-ok`, clean power-down |
| Embedded KPM | `bliss-zenith-v6-embedded-kpm.log` | PASS: `hello init, event: pre-kernel-init`, plus HELLO/SU/KPM count and clean power-down |
| Full KPM lifecycle | `bliss-zenith-v6-kpm-lifecycle.log` | PASS: control0, list/info, missing-module `ENOENT`, unload, reload and clean power-down |
| Additional KASLR boot 2 | `apatch-validation/logs/bliss-patched-v6-kaslr-2.log` | PASS with runtime payload base `ffffffff9922c000` |
| Additional KASLR boot 3 | `apatch-validation/logs/bliss-patched-v6-kaslr-3.log` | PASS with runtime payload base `ffffffffbf82c000` |
| SMP2 | `bliss-zenith-v6-smp2.log` | PASS: all HELLO/SU/KPM markers with two vCPUs |
| Patch -> unpatch | `bliss-zenith-v6-unpatch-exact.log` | PASS: restored image is **byte-identical** to the supplied stock kernel |
| Restored-image boot | `bliss-zenith-v6-restored-boot.log` | PASS: userspace, stock `ENOENT` HELLO result, clean power-down |

Base patched image SHA-256: `9debb51dc00aac96cb9660446b00c51205ee0e3c20df6257c24efdbb4380292f`.
Embedded-KPM image SHA-256: `5796e62a3537bf7f600c5742716ccb823eefe92b241f93efe1f3a2d2b3c3497f`.
Lifecycle image SHA-256: `f139f35512ee8565c6cceecc97e01bc41e86975c0f2bd1fa3e7423beab937379`.
Restored image SHA-256: `400065f7a331d111e3928bd00a195a8f5420b73ec630045aab5532c1e3a0415c` (exact stock match).

## Root causes closed in this iteration

1. **No suitable in-place hole:** added a separate aligned last PT_LOAD rather than using live BSS/BRK.
2. **Legacy source overwrite:** moved the new source beyond every legacy destination by inserting before the relocation trailer. An earlier header-padding design was disproved by guest-RAM GDB inspection.
3. **Decompressed-size metadata:** updated the linked suffix `input_len/output_len` pair and made `init_size` cover both output and flat extents.
4. **Late NX fault:** guarded direct `change_page_attr_set_clr` operations around the payload because Bliss bypasses higher-level `set_memory_nx` wrappers in `mark_rodata_ro`.
5. **Unpatch state:** separated original stream size from slot size and restored original vendor `init_size`; exact byte restoration was verified with SHA-256 and `cmp`.

## Scope limits

These are minimal-Linux-initramfs QEMU results. They do not prove a complete Bliss Android OS boot, Android recovery install/uninstall, physical-device boot, apd startup, production signing, or a fully hardened no-W+X design. Those remain separate work items.
