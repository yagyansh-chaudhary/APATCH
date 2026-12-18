# Boot / Runtime Test — FINAL (RT-FINAL) — 2026-11-07

Scope: final boot test of the size-fit patched WSL2 kernel on the user's own
WSL2 (authorized), per PORT_REPORT.md §6 items 1-4. No source edits were made.

## 1. Artifacts under test (verified before boot)

| artifact | path | size |
|---|---|---|
| patched size-fit bzImage | `porting/build/boottest/rtB-fit.bzImage` | 15377408 B (= stock exactly) |
| stock control bzImage | `porting/build/boottest/wsl2-kernel.bzImage` | 15377408 B |
| fixed kpimg payload | `porting/build/kpimg-x86` | 239400 B |
| superkey | `port-superkey-1158` | — |

Static verification of `rtB-fit.bzImage` (python zlib, payload at gzip magic
`0x42c4`, i.e. header `payload_offset=0x2c4` + setup sectors):

- gzip stream decompresses cleanly to a 43706248 B ELF (`7f454c46`).
- `payload_length @0x24c = 0xe978ae`, `init_size @0x260 = 0x2a4a000` — both
  identical to stock (header fields kept stock, per the HCS-safe repack).
- Payload markers present in the decompressed ELF: `KP x86` x5, `hello1158` x1,
  `KP1158` x1. Stock ELF has zero of these. **The fixed payload (VA-math fix +
  unconditional early printk) IS in the image.**
- File size identical to stock (15377408 B), so the size-fit condition HCS
  demands is satisfied.

## 2. Harness

`porting/scripts/boot_test_v3.ps1` (proven: stock control boots at the custom
path with a forward-slash ascii `.wslconfig`). The shipped script targets the
now-removed `kali-linux` distro; a byte-identical copy
`porting/scripts/boot_test_v3_final.ps1` was made with the distro name changed
to `Ubuntu` (the only other registered distro; Debian also present). No other
change. Distro fact: `wsl -l -v` lists only `Debian` (default) and `Ubuntu`;
`kali-linux` is gone since 2026-11-05.

Command (RT-FINAL):

```
powershell.exe -NoProfile -ExecutionPolicy Bypass -File \
  "/c/Users/user/Desktop/apatch/APATCH PORT/porting/scripts/boot_test_v3_final.ps1" \
  "/c/Users/user/Desktop/apatch/APATCH PORT/porting/build/boottest/rtB-fit.bzImage"
```

Full output captured to `porting/build/boottest/final_rtBfit_output.txt`.

## 3. Verdicts

### 3.1 Control (stock kernel at custom path) — PASS

`wsl2-kernel.bzImage` staged at `C:/Users/user/apatch-boot-test/bzImage` with
`.wslconfig` = `[wsl2]\nkernel=C:/Users/user/apatch-boot-test/bzImage`:
`wsl -d Ubuntu -- dmesg` -> exit 0, **447 dmesg lines**, first line:

```
[    0.000000] Linux version 6.18.40.1-microsoft-standard-WSL2 (root@71c659030f6c) (gcc (GCC) 13.2.0, GNU ld (GNU Binutils) 2.41) #1 SMP PREEMPT_DYNAMIC Fri Jul 31 22:12:15 UTC 2026
```

No `KP x86`/`hello1158` markers (expected). Harness + custom kernel path are
sound. (Re-confirmed again at the end of the session: exit 0, 447 lines.)

### 3.2 RT-FINAL (rtB-fit.bzImage, size-fit) — FAIL: HCS `ERROR_TIMEOUT`, zero dmesg

Harness run: `boot: timedOut=False wsl_exit= elapsed=61.3s dmesg_lines=7`,
and those 7 lines are the wsl.exe error, verbatim:

```
This operation returned because the timeout period expired.
Error code: Wsl/Service/CreateInstance/CreateVm/ERROR_TIMEOUT
```

No `Linux version` line, no `KP x86`, no `panic`, no `RIP:` — the VM never
reached a state where `dmesg` could run. Reproduced identically 4 times:

1. via `boot_test_v3_final.ps1` (harness, watchdog 120 s) — `ERROR_TIMEOUT`
2. manual `wsl -d Ubuntu -- dmesg` (150 s) — `ERROR_TIMEOUT`
3. background boot + 150 s state polling — Ubuntu stayed `Stopped`,
   `ERROR_TIMEOUT`
4. manual boot with 240 s timeout — `ERROR_TIMEOUT`

The `rtB-fit-libdeflate.bzImage` variant (same size, libdeflate backend) gives
the identical `ERROR_TIMEOUT`.

**Key change vs the 2026-11-05 findings:** the grown images were rejected with
`E_INVALIDARG`; the size-fit image is no longer `E_INVALIDARG` — it is
accepted far enough to start CreateVm but the VM boot exceeds WSL's internal
~60 s CreateVm timeout. So the size-fit repack cleared the HCS size gate, but
the patched kernel does not come up (or comes up too slowly) inside the
utility VM.

### 3.3 Supercall — NOT RUN (boot failed)

The harness skips the supercall when boot fails. No `/tmp/sc_test` run, so no
`0x11581158` observation. Expected value on a working patched x86_64 kernel:
`syscall(76, "port-superkey-1158", ver_and_cmd(0x1000))` -> `0x11581158`;
stock control returns `errno=2` (ENOENT, already verified 2026-11-05).

### 3.4 RT-C KPM extras — NOT RUN (payload not alive)

`rtC-fit.bzImage` was not built/booted: step 4 is conditional on the RT-FINAL
payload being alive, and it is not. No KPM/`EXTRA_EVENT_PRE_KERNEL_INIT`
dmesg lines to report.

## 4. Pass/fail vs PORT_REPORT.md §6 items 1-4

| §6 item | status | evidence |
|---|---|---|
| 1. WSL2 boot of full runtime with FIXED payload | **FAIL (partial progress)** | size-fit image passes the HCS *size* gate (no more `E_INVALIDARG`) but VM creation times out (`ERROR_TIMEOUT`) with zero dmesg; payload markers verified present in the decompressed ELF, so the payload is correctly embedded — the kernel just doesn't reach a bootable state in the WSL2 VM |
| 2. Supercall from userspace returns `0x11581158` | **NOT VERIFIED** | requires a booting patched image; boot failed |
| 3. SU hooks on x86_64 syscalls | **NOT VERIFIED** | requires payload alive at boot |
| 4. KPM loading with x86_64 relocations at runtime | **NOT VERIFIED** | RT-C extras not run |

## 5. Interpretation / next leads

- The size-fit repack is *structurally* correct (identical file size, stock
  `payload_length`/`init_size`, valid gzip -> valid ELF with the KP markers),
  and the stock image boots from the identical staging path in the same
  session. So the remaining blocker is the *patched kernel itself* not coming
  up under WSL2's loader within the CreateVm timeout — consistent with the
  payload hooking `start_kernel` and either hanging/crashing very early (before
  console/dmesg is reachable from the VM) or the early-printk path not being
  reached.
- Next debugging step would be to capture the VM's serial/console output
  during the timed-out CreateVm (WSL `wsl --debug-shell` / `dmesg` via
  `wsl.exe --system` or enabling `kernelConsole` in `.wslconfig`) to see whether
  the `KP x86: entry reached (pre-validation)` printk fires at all before the
  timeout — that distinguishes "hook crashes before printk" from "printk fires
  but userspace never starts".
- No crash RIP is available because no dmesg is produced; there is no `bad:`
  stage line because the payload's staged prints never execute far enough to
  emit one within the window.

## 6. Environment / cleanliness

- All runs done strictly sequentially from Windows; no wsl.exe command was run
  concurrently with the harness (the harness itself does `wsl --shutdown`).
- `.wslconfig` and `C:\Users\user\apatch-boot-test` were removed afterwards;
  final state verified: default distro boots clean (`wsl -d Ubuntu -- echo` OK),
  `wsl -l -v` shows Debian (default) + Ubuntu, both Stopped, no custom
  `.wslconfig` present.
- Untrusted bzImages were only ever passed as path arguments, never executed
  directly.
