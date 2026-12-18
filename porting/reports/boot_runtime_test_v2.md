# Boot / Runtime Test Report v2 — APatch x86/x86_64 port on the user's own WSL2 kernel

- Date: 2026-11-05
- Host: Windows 11 Home 10.0.26200, WSL2, distro `kali-linux`
- Kernel under test: WSL2 6.18.40.1-microsoft-standard-WSL2
  (`C:\Program Files\WSL\tools\kernel`, md5 `62371d59d3ee7eeb97ffc1a1693fa367`,
  15377408 B = local copy `porting/build/boottest/wsl2-kernel.bzImage`)
- Patched image: `porting/build/boottest/rtB.bzImage` (15377408 B, md5
  `ad8bbebeb91b70c138d0cd33d2146886`, built Nov 5 04:46 by `make_rtB.py`)
  = stock bzImage + NEW `kpimg-x86` (239400 B, md5 header `KP1158` at blob+0x3a1a0),
  superkey `port-superkey-1158`, hook `call rel32` at `start_kernel+4` ->
  trampoline -> blob+0 (`kpimg_x86_entry`).
- Test harness: `porting/scripts/boot_test.ps1` + manual single-boot staging
  (`C:\Users\user\apatch-boot-test2\bzImage` + `.wslconfig` `[wsl2] kernel=`).

## Pre-flight state

- `rtB.bzImage` verified present and complete: 15377408 B, valid bzImage
  (`file`: "Linux kernel x86 boot executable, bzImage, version 6.18.40.1-microsoft-standard-WSL2 ...
  gzip compressed"), differs from stock at char 589 (payload), contains
  `port-superkey-1158`, `KP x86`, `hello1158`, `KP1158` strings in the flat image.
- `kpimg-x86` = 239400 B (the payload-silent bug fix per
  `payload_silent_diagnosis.md`: trampoline aimed at blob+0, not the stale
  KP_X86_ENTRY_OFFSET 0x600).
- `/c/Users/user/.wslconfig` contained a leftover test kernel line
  (`kernel=C:\Users\user\kpimg-bin\kernel-patched`, a path that no longer exists);
  backups `.wslconfig.apatch-backup` and `.wslconfig.pre-rtB-backup` existed.
  `boot_test.ps1` removed the stale `.apatch-backup`, backed up the current
  config, and restored it afterwards. Final state after all tests: original
  `.wslconfig` (the `kpimg-bin` line) restored; the stale `kpimg-bin` path is
  broken (dir does not exist) so WSL2 falls back to the stock kernel — confirmed
  by booting with the config removed entirely (448 dmesg lines, stock 6.18.40.1).

## Step 1 — RT-B boot via boot_test.ps1

Command (from Windows Git Bash):

```
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "/c/Users/user/Desktop/apatch/APATCH PORT/porting/scripts/boot_test.ps1" "/c/Users/user/Desktop/apatch/APATCH PORT/porting/build/boottest/rtB.bzImage"
```

Full output captured to `porting/build/boottest/rtB_boot_output.txt` (overwritten; UTF-16LE from PowerShell redirect).

Verdict: **script exit 1 — "BOOT FAILED or dmesg unavailable"**, WSL error:

```
The parameter is incorrect.
Error code: Wsl/Service/CreateInstance/CreateVm/HCS/E_INVALIDARG
```

i.e. HCS refused to create the VM with `rtB.bzImage` — the same rejection the
earlier `rtA.bzImage` got (see `boot_runtime_test.md` RT-A). No dmesg at all.

### Diagnosis of the E_INVALIDARG

Static comparison of the three bzImages (setup header diff vs stock):

| field | stock | rtA-fixed (boots) | rtB (rejected) |
|---|---|---|---|
| payload_length @0x24c | 0xe978ae | 0xea3177 | 0xea334f |
| init_size @0x260 | 0x2a4a000 | 0xea744 | 0xea762 |
| file size | 0xeaa400 | 0xeaa400 | 0xeaa400 |
| ph[0] filesz/memsz | 0x1e910cc | 0x1ecb588 | 0x1ecb808 |

`rtB` is structurally identical to the boot-proven `rtA-fixed` except the payload
is 0x280 B larger (filesz 0x1ecb808 vs 0x1ecb588) and the gzip payload grew
0x4d8 B (payload_length 0xea334f vs 0xea3177). The bzImage headers themselves are
well-formed (magic `HdrS`, version 0x20f, payload magic `1f 8b`, init_size sane).
The `file` tool parses rtB fine.

Cross-checks performed (all sequential, WSL shut down between):

1. `boot_test.ps1` with `rtA-fixed.bzImage` (known-good from the earlier report):
   **also fails now with the same E_INVALIDARG** — so the failure is NOT specific
   to rtB's larger payload; the harness/environment regressed since the earlier
   successful RT-A2 run.
2. Manual staging of rtB at `C:\Users\user\apatch-boot-test2\bzImage` with a
   PowerShell-written `.wslconfig`: boots fine (447-449 dmesg lines, userspace
   reached, no panic) — **but no KP x86 / hello1158 lines**, same as rtA-fixed.
   Note: every boot printed `wsl: Invalid escaped character: 'U' in
   C:\Users\user\.wslconfig:2`, yet WSL still booted (the kernel= line is
   apparently ignored when the escape is invalid, so these "manual" boots were
   actually the STOCK kernel — see below).
3. Booting with `.wslconfig` removed entirely (stock kernel): 448 dmesg lines —
   identical behaviour. Booting with the stock kernel copied to the custom path:
   also fine. So all manual boots above were stock-kernel boots.

Conclusion: `boot_test.ps1`'s `Start-Job { wsl -d kali-linux -- dmesg }` path is
currently getting E_INVALIDARG even for images that boot manually — the harness
itself (or the WSL service state after `wsl --shutdown` inside the script) is
the problem, not rtB. This is an environment/harness regression, not a payload
regression. (rtB itself still has not been booted through a *confirmed* custom-kernel
path — every custom-path attempt so far silently fell back to stock because of
the backslash escape warning.)

## Step 2 — manual patched-boot + supercall test

Because step 1's harness is broken, the patched boot was attempted manually
(stage rtB at `C:\Users\user\apatch-boot-test2\bzImage`, `.wslconfig` with
`kernel=C:\Users\user\apatch-boot-test2\bzImage`, `wsl --shutdown`, boot with
120 s timeout). Result: **boot succeeded (wsl_exit=0, dmesg 447 lines) but every
attempt printed `wsl: Invalid escaped character: 'U'`, so WSL used the stock
kernel.** KP/dmesg grep inside the VM:

```
(no KP x86 / hello1158 / supercall lines; only the two "Command line:" lines matched)
dmesg_lines=447
```

Supercall userspace test inside that session (actually stock kernel):

```
arch=x86_64 __NR_supercall=76 key="port-superkey-1158" cmd=0x1000 ver_and_cmd=0xd0911581000
supercall failed: errno=2 (No such file or directory)
sc_exit=0
```

errno=2 (ENOENT) = `sys_ni_syscall` on an unpatched kernel. Captured verbatim to
`porting/build/boottest/rtB_supercall_output.txt`. **Expected `0x11581158` NOT
obtained — the patched kernel was never actually the one running.** Cleanup done:
original `.wslconfig` restored, `apatch-boot-test2` removed, `wsl --shutdown`.

## Step 3 — RT-C extras (KPM at patch time)

```
cd porting/build && wsl -d kali-linux -- bash -lc './kptools-x86port -p -i boottest/wsl2-kernel.bzImage -k kpimg-x86 -s port-superkey-1158 -o boottest/rtC.bzImage -M kpms/demo-hello-x86_64.kpm -T kpm -V EXTRA_EVENT_PRE_KERNEL_INIT'
```

(`kptools-x86port`, built Nov 5 12:02, is the newer x86port binary; it is a Linux
ELF, so it must run inside WSL.)

Result: **FAILED — no rtC.bzImage produced** (rc=255). Verbatim tail:

```
[-] KernelPatch/tools/kallsym.c:946/correct_addresses_or_offsets_by_banner(); correct address or offsets error
[+] x86 after-tokens: trying offsets table after token_index
[?] no linux_banner, CONFIG_KALLSYMS_ALL=n
[-] KernelPatch/tools/x86_64.c:1086/inject_x86_kpimg_with_extra(); cannot resolve x86 start_kernel
```

Root cause: this WSL2 kernel has `CONFIG_KALLSYMS_ALL=n`, so
`correct_addresses_or_offsets_by_banner()` fails and `start_kernel` cannot be
resolved by the upstream tools path -> `inject_x86_kpimg_with_extra` aborts.
(The working rtB path bypasses this via the verified kallsyms anchors in
`make_rtB.py`.) Per procedure, RT-C boot was skipped.

## Pass/fail vs PORT_REPORT.md §6 items 1-4

| §6 item | Verdict | Evidence |
|---|---|---|
| 1. WSL2 boot re-test of the full runtime (`kpimg-x86`) | **NOT VERIFIED (harness regression)** | `boot_test.ps1` now returns HCS E_INVALIDARG even for the previously-booting `rtA-fixed.bzImage`; manual custom-kernel boots silently fall back to stock (backslash escape warning in `.wslconfig`), so the patched kernel could not be confirmed running. rtB image itself is well-formed (valid bzImage, strings present, hook bytes in place). |
| 2. Supercall from userspace returning `SUPERCALL_HELLO_ECHO` (`0x11581158`) | **NOT VERIFIED** | Test ran against the stock kernel: `syscall(76,...)` -> ENOENT (errno=2), `sc_exit=0`. Patched kernel was never the active one in any session. |
| 3. SU hooks on x86_64 syscalls | **NOT VERIFIED** | No runtime evidence; no KP lines in any dmesg. |
| 4. KPM loading with x86_64 relocations (`-M/-T/-V` at patch time) | **FAIL at patch time** | `kptools-x86port -p ... -M demo-hello-x86_64.kpm -T kpm -V EXTRA_EVENT_PRE_KERNEL_INIT` aborts: `cannot resolve x86 start_kernel` after `correct_addresses_or_offsets_by_banner(); correct address or offsets error` (CONFIG_KALLSYMS_ALL=n fallback broken). No rtC.bzImage. |

## Verbatim KP / dmesg / supercall lines

- RT-B via boot_test.ps1: none — VM creation failed: `The parameter is incorrect. Error code: Wsl/Service/CreateInstance/CreateVm/HCS/E_INVALIDARG` (in `rtB_boot_output.txt`).
- Manual patched-boot attempt: dmesg grep for `KP x86|hello1158|supercall|panic|RIP:` -> no payload lines; `dmesg_lines=447` (stock kernel was running due to the `.wslconfig` escape warning).
- Supercall (verbatim, `rtB_supercall_output.txt`):
  `arch=x86_64 __NR_supercall=76 key="port-superkey-1158" cmd=0x1000 ver_and_cmd=0xd0911581000` /
  `supercall failed: errno=2 (No such file or directory)` / `sc_exit=0`.

## Crashes

None. No panic, no `RIP:`, no hang in any boot. The only failures were HCS
rejecting the VM in the `boot_test.ps1` harness path (E_INVALIDARG) and the
kptools kallsyms abort for RT-C.

## Environment notes for the next attempt

- `boot_test.ps1`'s `Start-Job` boot path currently fails with E_INVALIDARG even
  for known-good images; manual `wsl.exe -d kali-linux` boots work. Investigate the
  job/redirect context (or WSL service state after `wsl --shutdown` inside the
  script) before re-running.
- Any manually written `.wslconfig` must use PowerShell `Set-Content` (or another
  method that writes literal single backslashes); bash heredoc/printf produced a
  config that WSL rejects with `Invalid escaped character: 'U'` and then silently
  boots the stock kernel — making a "patched boot" test invalid. Always verify the
  running kernel (e.g. check dmesg for a payload marker or compare behaviour)
  rather than trusting the config file alone.
