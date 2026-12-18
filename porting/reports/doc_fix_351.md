# Doc fix: i386 supercall number 351 -> 92

Date: 2026-11-08

The correct i386 `__NR_supercall` is **92** (i386 `__NR_truncate=92`), as used by
all code copies (APatch `apd/src/supercall.rs`, `app/src/main/cpp/uapi/scdefs.h`,
KernelPatch engine `scdefs.h`). The "351" was a wrong early draft
(see `porting/reports/app_x86_audit.md`). This change corrects the stale
"x86=351" doc claims only; no source code was touched.

## Files changed (file:line)

- `porting/PORTING_PLAN.md:209` — `x86=351` -> `x86=92 (i386 __NR_truncate=92)`
- `porting/PORT_REPORT.md:44` (Phase 5 status table) — `x86=351` -> `x86=92 (i386 __NR_truncate=92)`
- `porting/dist/README.txt:52` — `syscall(351, ...)` -> `syscall(92, ...)` for x86_32
- `porting/dist/README.txt:53` — `x86=351` -> `x86=92 (i386 __NR_truncate=92)`

## Verified already-correct (no change needed)

- `porting/PORT_REPORT.md:172-176` (§6 item 2) — already states "i386 = 92
  (`__NR_truncate`...)"; the quoted "351" there only flags the earlier draft as wrong.
- `porting/PORT_REPORT.md:221-224` (§7 item 7) — already states "92 i386 ...
  i386 `__NR_truncate`=92"; "351" mentioned only as the wrong earlier draft.

## Not touched

- `porting/reports/*.md` — historical audit reports (incl. `app_x86_audit.md`,
  written by another agent); their "351" mentions are explanatory ("was wrong"),
  not live claims.
- `porting/build/**` dmesg logs — "351" occurrences are kernel timestamps
  (e.g. `[    0.000351]`), unrelated.
- `porting/scripts/package_release.sh:157-158` — generates `dist/README.txt`
  content; contains the same stale 351 example text and should be fixed in a
  follow-up if the script is the source of README.txt (left untouched here per
  task scope: doc files only).

## Follow-up applied 2026-11-08 (package_release.sh 351 -> 92)

- `porting/scripts/package_release.sh:157-158` — stale `syscall(351, ...)` / `x86=351`
  replaced with `syscall(92, ...)` / `x86=92 (i386 __NR_truncate=92)`, matching
  `porting/dist/README.txt:52-53`; verified via `grep -n "351\|syscall(92"` (no 351 left)
  and `bash -n` (syntax OK).
- Re-ran `package_release.sh` after confirming from source that it writes only under
  `porting/dist` (`$OUT_DIR`); `porting/dist` was backed up first to
  `porting/dist.bak-20261108` (cp -r).
- Regenerated `porting/dist` now ships current artifacts: kpimg-x86 234344 B (2026-11-08
  rebuild), kpimg-x86_32 500096 B, kptools-linux-x86_64, kptools, kptools-x86port, both
  demo KPMs; new `MANIFEST.txt` (size+sha256) and `README.txt` with the corrected
  `syscall(92, ...)` example at lines 52-53.
