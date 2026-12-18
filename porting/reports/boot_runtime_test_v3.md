# Boot / Runtime Test Report v3 — APatch x86/x86_64 port on the user's own WSL2 kernel

- Date: 2026-11-05
- Host: Windows 11 Home 10.0.26200, WSL 3.0.1.0 (store), kernel 6.18.40.1-microsoft-standard-WSL2
- Distros used: `kali-linux` (original, see incident below), then `Debian` (re-registered) and
  `Ubuntu` (freshly installed from the Store) after the kali-linux registration was lost.
- Kernel under test: WSL2 6.18.40.1 stock
  (`porting/build/boottest/wsl2-kernel.bzImage`, md5 `62371d59d3ee7eeb97ffc1a1693fa367`,
  15377408 B)
- Patched image: `porting/build/boottest/rtB.bzImage` (15377408 B, md5
  `ad8bbebeb91b70c138d0cd33d2146886`) = stock + `kpimg-x86` (239400 B, md5
  `cdd08af2b49ca7c9260b5bd394c784d4`, KP1158 header at blob+0x3a1a0), superkey
  `port-superkey-1158`, hook `call rel32` at `start_kernel+4` (flat 0x22afb04,
  file 0x24afb04) -> trampoline at flat 0x1ecb800 (file 0x20cb800) -> blob+0
  (`kpimg_x86_entry`, flat 0x1e910d0).
- Harness: NEW `porting/scripts/boot_test_v3.ps1` (boot_test.ps1 left untouched).

## 1. Harness fixes applied in boot_test_v3.ps1

1. `.wslconfig` written by PowerShell `Set-Content -Encoding ascii` with a
   FORWARD-SLASH path (`kernel=C:/Users/user/apatch-boot-test/bzImage`) — verified on
   disk as raw bytes `5b 77 73 6c 32 5d 0d 0a 6b 65 72 6e 65 6c 3d 43 3a 2f ...`
   (single `/`, no `\U` escape). This removes the v2 `Invalid escaped character: 'U'`
   silent-fallback bug: the custom kernel IS now used (proven by the stock-at-custom-path
   control booting and the patched images being rejected — see below).
2. Boot is a plain synchronous `wsl.exe` call via `Start-Process` polled with a watchdog
   (default 120 s), NOT `Start-Job`. (v2's `Start-Job` path produced E_INVALIDARG even for
   known-good images; the redirect/polling shape made no difference — the rejection is
   image-content-driven, see §3.)
3. After boot, the running kernel is verified from inside the VM (`Linux version` line +
   grep for `KP x86|hello1158|supercall|kpm|panic|RIP:`) before any result is trusted, and
   the supercall test runs in the SAME boot via a staged `run_sc.sh`.
4. `.wslconfig` backup/restore and staging-dir cleanup are preserved; the script also
   waits for the staged file lock to be released before re-copying.

Script run (from Windows bash):

```
powershell.exe -NoProfile -ExecutionPolicy Bypass -File ".../porting/scripts/boot_test_v3.ps1" ".../boottest/rtB.bzImage"
```

Full output captured to `porting/build/boottest/v3_rtB_full_output.txt`.

## 2. Control boot (harness sanity)

Stock `wsl2-kernel.bzImage` staged at `C:\Users\user\apatch-boot-test\bzImage` with the
forward-slash `.wslconfig`, booted with `wsl -d Ubuntu -- dmesg` (also Debian):

- `v3X_stock_ubuntu.txt` / `v3Z2_stock.txt` / `v3H_stock.txt`: **459 / 430 / 430+ dmesg
  lines**, first line verbatim:

```
[    0.000000] Linux version 6.18.40.1-microsoft-standard-WSL2 (root@71c659030f6c) (gcc (GCC) 13.2.0, GNU ld (GNU Binutils) 2.41) #1 SMP PREEMPT_DYNAMIC Fri Jul 31 22:12:15 UTC 2026
```

No `KP x86` / `hello1158` / `panic` / `RIP:` lines (expected — stock). The harness boots a
known image and the custom `kernel=` path is honored. **Control: PASS.**

Supercall on the stock kernel (control, inside the VM):

```
arch=x86_64 __NR_supercall=76 key="port-superkey-1158" cmd=0x1000 ver_and_cmd=0xd0911581000
supercall failed: errno=2 (No such file or directory)
```

errno=2 (ENOENT) = `sys_ni_syscall` on an unpatched kernel — the expected control result.

## 3. RT-B boot verdict: rtB.bzImage is REJECTED by HCS — E_INVALIDARG, no dmesg

Every boot attempt of rtB.bzImage (via boot_test_v3.ps1, via manual staging, on
`kali-linux`, `Debian`, and `Ubuntu`) fails in ~1-3 s with (verbatim, UTF-16LE decoded from
`v3_rtB.bzImage_dmesg.txt` / `v3Y_rtB_ubuntu.txt` / `v3G_rtB.txt` / `v3D_rtB_debian.txt`):

```
The parameter is incorrect.
Error code: Wsl/Service/CreateInstance/CreateVm/HCS/E_INVALIDARG
```

No dmesg at all — the VM is refused at image load, before any kernel code runs, so there
are **no KP lines, no panic, no RIP:** to report.

### 3.1 The rejection is image-specific, not harness- or path-specific

Same session, same path, same config, back-to-back:

| image staged at `C:/Users/user/apatch-boot-test/bzImage` | result |
|---|---|
| `wsl2-kernel.bzImage` (stock) | boots, 430-459 dmesg lines |
| `rtA-fixed.bzImage` (booted successfully in the v1 report at ~02:00) | **now also E_INVALIDARG** (`v3Z3_rtA.txt`) |
| `rtB.bzImage` | E_INVALIDARG |
| `rtB` with stock `init_size` (0x2a4a000) patched back at 0x260 | different error: `Error: 0x80041001 ... ConfigureGpu/HCS/VM_E_INVALID_STATE` (`v3Z_rtB_initstock.txt`) |

So: any image whose gzip payload grew into the file tail slack is rejected by this WSL
3.0.1.0/HCS build; the stock image (whose payload still ends at 0xe9bb72, leaving 0xe88e
bytes of original slack untouched) boots fine from the exact same custom path.

### 3.2 Static analysis of rtB vs stock vs rtA-fixed (all in the decompressed ELF)

- All three ELFs are 0x29ae788 B, same entry 0x32bd050, same 3 program headers; only ph0
  `filesz/memsz` differ (stock 0x1e910cc, rtA 0x1ecb588, rtB 0x1ecb808) — the payload
  extension. ELF header bytes 0x60/0x68 only.
- Diff groups stock-vs-rtB: 206; ALL of them are inside the appended region
  (file 0x20910d0..0x20cb808 = payload+trampoline) **plus exactly one 4-byte group at
  0x24afb05** = the `start_kernel+4` hook rel32. Nothing else in the 43 MB ELF changed.
- rtB payload bytes == `kpimg-x86` except 92 bytes in the preset region
  (blob+0x3a1e1..0x3a3a0), which `make_rtB.py` fills in (superkey, offsets, patch_config) —
  expected.
- Hook: `e8 f7 bc c1 ff` at file 0x24afb04 -> target file 0x20cb800 = trampoline
  `50 e8 ca 58 fc ff 58 c3` -> target flat 0x1e910d0 = blob+0 (entry). Arithmetic verified.
- bzImage headers: only `payload_length` (0x24c) and `init_size` (0x260) differ from stock
  (rtB: 0xea334f / 0xea762; stock: 0xe978ae / 0x2a4a000). gzip ISIZE trailer matches the
  decompressed ELF size; `unused_data` after the gzip member is 0 in all three images;
  final 4 bytes are 0 in all three; `kernel_info_offset` (0x268 = 0xea4700, abs 0xea8700)
  still lands in the intact slack region and its `LToP` magic bytes are identical in all
  three files.
- Section headers: identical (0 diffs); the only section near the boundary (sh15,
  off 0x2090000 size 0x10cc) ends exactly at the stock text end 0x20910cc, untouched.

Conclusion: rtB is structurally a minimal, correct extension of the stock image — but HCS
in WSL 3.0.1.0 rejects any bzImage whose protected-mode payload has grown into the
original file-tail slack (it apparently validates `init_size`/payload against the
original layout). This is the same E_INVALIDARG that v2 saw; it is NOT the Start-Job race
and NOT the `.wslconfig` escaping — both of those harness bugs are fixed and proven by the
control. The earlier v1 success with rtA-fixed (WSL service state at ~02:00) shows the
image format was once accepted; the current WSL build rejects it.

## 4. Supercall return value

Because rtB never boots, the supercall could only be exercised against the stock kernel:

```
arch=x86_64 __NR_supercall=76 key="port-superkey-1158" cmd=0x1000 ver_and_cmd=0xd0911581000
supercall failed: errno=2 (No such file or directory)
sc_exit=1 (program exit; shell echo captured 0 in earlier runs)
```

**`0x11581158` was NOT obtained** — the patched kernel was never the running one in v3
(VM creation is refused). Expected value on a booted patched kernel remains
`SUPERCALL_HELLO_MAGIC = 0x11581158`.

## 5. RT-C extras (KPM at patch time) — still failing

No `porting/reports/kptools_kallsyms_fix.md` exists yet (the concurrent kallsyms agent had
not produced it at report time). Re-ran anyway:

```
wsl -d Ubuntu -- ./kptools-x86port -p -i boottest/wsl2-kernel.bzImage -k kpimg-x86 \
  -s port-superkey-1158 -o boottest/rtC.bzImage -M kpms/demo-hello-x86_64.kpm -T kpm -V EXTRA_EVENT_PRE_KERNEL_INIT
```

Result (verbatim tail): **no rtC.bzImage produced**

```
[-] KernelPatch/tools/kallsym.c:946/correct_addresses_or_offsets_by_banner(); correct address or offsets error
[+] x86 after-tokens: trying offsets table after token_index
[?] no linux_banner, CONFIG_KALLSYMS_ALL=n
[-] KernelPatch/tools/x86_64.c:1086/inject_x86_kpimg_with_extra(); cannot resolve x86 start_kernel
```

Same root cause as v2: `CONFIG_KALLSYMS_ALL=n` on this WSL2 kernel breaks the tools'
banner-based anchor resolution, so `inject_x86_kpimg_with_extra` aborts. RT-C skipped per
procedure.

## 6. Pass/fail vs PORT_REPORT.md §6 items 1-4

| §6 item | Verdict | Evidence |
|---|---|---|
| 1. WSL2 boot re-test of the full runtime (`kpimg-x86`) | **FAIL (image rejected by HCS)** | rtB.bzImage (and rtA-fixed now) -> `Wsl/Service/CreateInstance/CreateVm/HCS/E_INVALIDARG`, no dmesg. Stock at the same custom path boots (control PASS). rtB verified structurally correct (hook/trampoline/PT_LOAD/payload all consistent; only payload region + 4-byte hook differ from stock). |
| 2. Supercall from userspace returning `0x11581158` | **NOT VERIFIED** | Only stock kernel reachable: `syscall(76,...)` -> ENOENT (errno=2). Patched kernel never booted in v3. |
| 3. SU hooks on x86_64 syscalls | **NOT VERIFIED** | No runtime evidence; no KP lines in any dmesg (patched kernel never ran). |
| 4. KPM loading with x86_64 relocations (`-M/-T/-V` at patch time) | **FAIL at patch time** | `kptools-x86port ... -M demo-hello-x86_64.kpm -T kpm -V EXTRA_EVENT_PRE_KERNEL_INIT` aborts: `cannot resolve x86 start_kernel` after `correct_addresses_or_offsets_by_banner(); correct address or offsets error` (CONFIG_KALLSYMS_ALL=n). No rtC.bzImage. |

## 7. Verbatim KP / dmesg / supercall lines

- rtB boot attempts (all identical): `The parameter is incorrect.` /
  `Error code: Wsl/Service/CreateInstance/CreateVm/HCS/E_INVALIDARG` — **zero KP lines**,
  because the VM never starts.
- rtB with stock init_size: `Error: 0x80041001` /
  `Wsl/Service/CreateInstance/CreateVm/ConfigureGpu/HCS/VM_E_INVALID_STATE`.
- Stock control boot: `Linux version 6.18.40.1-microsoft-standard-WSL2 (root@71c659030f6c) (gcc (GCC) 13.2.0, GNU ld (GNU Binutils) 2.41) #1 SMP PREEMPT_DYNAMIC Fri Jul 31 22:12:15 UTC 2026`, 430-459 lines, no KP/hello/panic/RIP lines.
- Supercall on stock: `arch=x86_64 __NR_supercall=76 key="port-superkey-1158" cmd=0x1000 ver_and_cmd=0xd0911581000` /
  `supercall failed: errno=2 (No such file or directory)`.

## 8. Environment incident during testing (recovered)

Mid-session the `kali-linux` distro registration disappeared from WSL (`WSL_E_DISTRO_NOT_FOUND`)
after the custom-kernel boot failures wedged the utility VM; the WSL 3.x store no longer
listed any distro. Recovery: booted the re-registered `Debian`, then installed `Ubuntu`
from the Store (`wsl --install -d Ubuntu --no-launch`; Debian's Store hash check failed with
`TRUST_E_BAD_DIGEST`, Ubuntu installed cleanly), installed `gcc` inside Ubuntu for the
supercall test, and removed all custom `.wslconfig`/staging. Final state: no `.wslconfig`,
`Debian` + `Ubuntu` registered, stock kernel 6.18.40.1 boots normally.

## 9. Environment notes for the next attempt

- The v2 harness bugs are FIXED and proven: forward-slash ascii `.wslconfig` is honored
  (control boot used the custom path), and synchronous `Start-Process` boot works.
- The remaining blocker is HCS rejecting grown-payload bzImages on WSL 3.0.1.0. Next steps:
  either (a) keep the gzip payload within the ORIGINAL slot (compress harder / shrink
  kpimg so `payload_len <= 0xe978ae` and `init_size` stays 0x2a4a000), or (b) grow the
  FILE (append slack at the end, keep init_size semantics) instead of consuming the
  original tail, or (c) test on the WSL version that accepted rtA-fixed in v1.
- The kallsyms `-M` path still needs the `kptools_kallsyms_fix.md` work
  (CONFIG_KALLSYMS_ALL=n banner fallback) before RT-C can run.
