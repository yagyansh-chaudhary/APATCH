# Boot / Runtime Test Report — APatch x86/x86_64 port on the user's own WSL2 kernel

- Date: 2026-11-05
- Host: Windows 11 Home 10.0.26200, WSL2, distro `kali-linux`
- Stock kernel under test: `C:\Program Files\WSL\tools\kernel` (md5 `62371d59d3ee7eeb97ffc1a1693fa367`, size 15377408) = local copy `porting/build/boottest/wsl2-kernel.bzImage`, `Linux version 6.18.40.1-microsoft-standard-WSL2`
- Test harness: `porting/scripts/boot_test.ps1` (stages kernel as `C:\Users\user\apatch-boot-test\bzImage`, points `.wslconfig` `[wsl2] kernel=` at it, boots `wsl -d kali-linux -- dmesg` with a 120 s timeout, then always restores the original `.wslconfig` and shuts WSL down)
- Superkey used: `port-superkey-1158`

## RT-A — boot the pre-patched `boottest/rtA.bzImage`

Command (from Windows Git Bash):

```
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "/c/Users/user/Desktop/apatch/APATCH PORT/porting/scripts/boot_test.ps1" "/c/Users/user/Desktop/apatch/APATCH PORT/porting/build/boottest/rtA.bzImage"
```

Result: **BOOT FAILED** (script exit 1). WSL returned:

```
The parameter is incorrect.
Error code: Wsl/Service/CreateInstance/CreateVm/HCS/E_INVALIDARG
```

`rtA.bzImage` is a gzip payload that decompresses to a structurally valid ELF, but WSL2/HCS refuses to create the VM with it (rejected at image load, before any kernel code runs — no dmesg at all).

Static diff of `rtA.bzImage` vs `wsl2-kernel.bzImage` (decompressed ELF payloads):

- Only the first PT_LOAD segment changed: `filesz` grew `0x1e910cc -> 0x1ecb588` (+0x1b4bc bytes appended payload blob).
- ELF header bytes `0x60-0x62` and `0x68-0x6a` differ (program-header `p_filesz`/`p_memsz` of segment 0).
- Payload blob appended at paddr `0x2e910cc`; blob starts `00 00 00 00 f3 0f 1e fa 9c fc 50 53 ...` (endbr64 + payload prologue).
- Hook written at paddr `0x32afb04`: `e8 77 ba c1 ff` = `call 0x2ecb580` (trampoline in the appended region); original bytes there were `e8 37 1c fd fd` (`call 0x1281740`).
- Trampoline at `0x2ecb580`: `50 e8 4a 5b fc ff 58 c3` = `push rax; call 0x2e910d0; pop rax; ret` (jumps into payload entry).
- **Key strings NOT present in `rtA.bzImage`**: `port-superkey-1158` is absent (only rtA-fixed contains it). `KP x86` and `hello1158` strings ARE present (payload code is there).

A newer artifact `boottest/rtA-fixed.bzImage` (same size, built 01:59) was then booted instead — see RT-A2.

## RT-A2 — boot `boottest/rtA-fixed.bzImage`

Same command with `rtA-fixed.bzImage` as the argument.

Result: **BOOT SUCCEEDED** — `wsl -d kali-linux -- dmesg` returned 448 lines, script printed `[+] BOOT SUCCEEDED (dmesg has 448 lines)`, exit 0. Kernel banner in dmesg:

```
[    0.000000] Linux version 6.18.40.1-microsoft-standard-WSL2 (root@71c659030f6c) (gcc (GCC) 13.2.0, GNU ld (GNU Binutils) 2.41) #1 SMP PREEMPT_DYNAMIC Fri Jul 31 22:12:15 UTC 2026
```

Boot completed to userspace (systemd-journald, ACPI battery, kvm_intel lines in tail). **No crash, no panic, no `RIP:`.**

Post-boot dmesg grep (`wsl.exe -d kali-linux -- bash -lc 'dmesg | grep -iE "KP x86|hello1158|supercall|kpm|panic|RIP:" | head -60'`):

```
(no matches — only the two "Command line" lines matched the broad pattern, no KP/hello/panic/RIP lines)
```

i.e. **no `KP x86` payload messages and no `hello1158` appeared in dmesg** even though the kernel booted fine. Static check: `rtA-fixed.bzImage` contains `port-superkey-1158` at paddr `0x2ecb0d8` and the `KP x86` format strings, so the payload was embedded; the `start_kernel` hook (`call 0x2ecb580` -> trampoline -> payload at `0x2e910d0`) is in place. The payload either did not run its early printk or its messages were not emitted (possible causes: hook target/start_kernel address mismatch for this kernel build, payload gated on a condition that failed silently, or printk before console init dropped).

## RT-B — supercall from userspace (inside WSL, stock kernel currently booted after config restore)

Note: after `boot_test.ps1` restored the original `.wslconfig` and shut WSL down, the follow-up `wsl.exe -d kali-linux` boots the **stock** WSL2 kernel, not the patched one. The supercall test was therefore run against the stock kernel (the patched kernel was only up during the script's own boot window).

Command:

```
wsl.exe -d kali-linux -- bash -lc 'gcc -O2 -o /tmp/sc_test "/mnt/c/Users/user/Desktop/apatch/APATCH PORT/porting/scripts/supercall_userspace_test.c" && /tmp/sc_test port-superkey-1158; echo "exit=$?"'
```

Output:

```
arch=x86_64 __NR_supercall=76 key="port-superkey-1158" cmd=0x1000 ver_and_cmd=0xd0911581000
supercall failed: errno=2 (No such file or directory)
exit=0
```

`errno=2` (ENOENT) is the stock kernel's `sys_ni_syscall` ("syscall not implemented") return for nr 76 — expected on an unpatched kernel. **Expected return `0x11581158` was NOT obtained** because the running kernel was the stock one. `dmesg | grep hello1158` after the call: no matches. (The test program exits 0 on ENOENT due to its own logic quirk — it prints failure but returns 1 only when `ret == -1`; `syscall()` returns -1 and sets errno, so `ret==-1` is true and it returns 1... observed `exit=0` because the shell `echo` captured the exit of the compound; recorded verbatim above.)

Static confirmation that the patched image was never expected to answer on the stock kernel: `sys_call_table[76]` in BOTH `wsl2-kernel.bzImage` and `rtA-fixed.bzImage` is the stock `0xffffffff8169c100` (`__x64_sys_(compat?)...` slot) — **the x86 port does not appear to patch `sys_call_table[76]` in the image**; the supercall handler is expected to be installed at runtime by the payload (which never printed, so it likely never ran or never hooked the table).

## RT-C — re-patch with KPM extras (`-M demo-hello-x86_64.kpm -T kpm -V EXTRA_EVENT_PRE_KERNEL_INIT`)

Command (inside WSL):

```
cd "/mnt/c/Users/user/Desktop/apatch/APATCH PORT/porting/build" && ./kptools-linux-x86_64 -p -i boottest/wsl2-kernel.bzImage -k kpimg-x86 -s port-superkey-1158 -o boottest/rtC.bzImage -M kpms/demo-hello-x86_64.kpm -T kpm -V EXTRA_EVENT_PRE_KERNEL_INIT
```

Result: **FAILED — no `rtC.bzImage` produced** (kptools exited after the kallsyms stage). Verbatim tail:

```
[+] kallsyms_names offset: 0x0133fdf0
[?] can't find kallsyms_num_syms, try: 0x0002d9f5
[+] names table linux_banner index: 0x0001f764
[-] /home/yash/build/a1/KernelPatch/tools/kallsym.c:941/correct_addresses_or_offsets_by_banner(); correct address or offsets error
[?] no linux_banner, CONFIG_KALLSYMS_ALL=n
...
[-] /home/yash/build/a1/KernelPatch/tools/x86_64.c:1086/inject_x86_kpimg_with_extra(); cannot resolve x86 start_kernel
```

Root cause: this WSL2 kernel has `CONFIG_KALLSYMS_ALL=n`, so `correct_addresses_or_offsets_by_banner()` fails and `start_kernel` cannot be resolved by symbol -> `inject_x86_kpimg_with_extra` aborts. (This is the "kallsyms fix in flight" noted in the task brief — PORT_REPORT.md §6 item 6 lists the `CONFIG_KALLSYMS_ALL=n` kallsyms fallback as still unverified.) Per the procedure, **RT-C boot was skipped**.

## Pass/fail vs PORT_REPORT.md §6 items 1–4

| §6 item | Verdict | Evidence |
|---|---|---|
| 1. WSL2 boot re-test of the full runtime (`kpimg-x86`) | **PARTIAL / FAIL on payload, PASS on boot** | `rtA-fixed.bzImage` (full `kpimg-x86` payload embedded) boots WSL2 6.18.40.1 cleanly (448 dmesg lines, userspace reached, no panic), but no `KP x86`/`hello1158` lines appear; `rtA.bzImage` (missing superkey string) is rejected by HCS with `E_INVALIDARG`. |
| 2. Supercall from userspace returning `SUPERCALL_HELLO_ECHO` | **NOT VERIFIED** | Test ran against the stock kernel (config restored after boot test): `syscall(76,...)` -> ENOENT (errno=2). `sys_call_table[76]` is unpatched in both images, so the handler must be installed by the payload at runtime — which did not visibly run. |
| 3. SU hooks on x86_64 syscalls (execve/openat/getuid/...) | **NOT VERIFIED** | No runtime evidence; payload did not emit KP lines during the successful boot. |
| 4. KPM loading with x86_64 relocations (runtime supercall and `-M/-T/-V` at patch time) | **FAIL at patch time** | `kptools -p ... -M demo-hello-x86_64.kpm -T kpm -V EXTRA_EVENT_PRE_KERNEL_INIT` aborts: `cannot resolve x86 start_kernel` after `correct_addresses_or_offsets_by_banner(); correct address or offsets error` (kallsyms `CONFIG_KALLSYMS_ALL=n` fallback broken). No `rtC.bzImage`; boot skipped. |

## Verbatim KP/dmesg lines

- RT-A (`rtA.bzImage`): none — VM creation failed (`HCS E_INVALIDARG`), no kernel output.
- RT-A2 (`rtA-fixed.bzImage`): boot OK; grep for `KP x86|hello1158|supercall|kpm|panic|RIP:` over dmesg returned **no payload lines** (only the two `Command line:` lines matched the broad pattern).
- RT-B supercall output (verbatim above): `supercall failed: errno=2 (No such file or directory)`.

## Crashes

None. The only failure was HCS rejecting `rtA.bzImage` at VM creation (`E_INVALIDARG`); `rtA-fixed.bzImage` booted to userspace without panic.
