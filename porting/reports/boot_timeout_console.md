# Boot Timeout Console/Debug Investigation — 2026-11-07

Scope: per the RT-FINAL report (`boot_runtime_test_final.md`), the size-fit patched
kernel `porting/build/boottest/rtB-fit.bzImage` (15377408 B = exact stock size)
passes the HCS size gate but `CreateVm` now ends in `ERROR_TIMEOUT` after ~60 s with
ZERO dmesg. Goal of this session: capture the patched kernel's early console to see
whether `KP x86: entry reached (pre-validation)` fires, or where it hangs. No source
edits were made; this file is the only artifact written (plus helper scripts/logs).

Environment: Windows 11 26200, WSL 3.0.1.0 (kernel 6.18.40.1-1), WSLg 1.0.79.
Distros: Debian (default), Ubuntu — both WSL2. All boots run strictly sequentially
from Windows bash; `wsl --shutdown` before every attempt; no `wsl.exe` run while a
boot was in flight.

## 1. Attempt A — earlyprintk/console on serial (rtB-fit)

Staging: `C:\Users\user\apatch-boot-test\bzImage` = byte-copy of `rtB-fit.bzImage`
(sha256 d05b950ff09cdccdcbc01218d975132e2a57d5b04daa0403783c67df4251360a, verified
after copy). `.wslconfig` written via PowerShell `Set-Content -Encoding ascii`
(CRLF, forward slashes), raw bytes verified:

```
[wsl2]
kernel=C:/Users/user/apatch-boot-test/bzImage
kernelCommandLine=earlyprintk=serial,ttyS0,115200 console=ttyS0,115200
```

Boot: `timeout 150 wsl -d Ubuntu -- true` run in background, output to files.

Result: `rc=127 elapsed=61s`. stdout (536 B, UTF-16, verbatim after null-strip,
saved to `porting/reports/wslA_output.txt`):

```
This operation returned because the timeout period expired.
Error code: Wsl/Service/CreateInstance/CreateVm/ERROR_TIMEOUT
If this error was unexpected, please consider searching for existing issues or filing a new issue at https://github.com/microsoft/WSL/issues.
```

stderr: empty. **No serial/console text of any kind appeared on the wsl.exe
stdout/stderr** — no `Linux version`, no earlyprintk output, no `KP x86` line, no
panic. The kernelCommandLine was accepted (no config parse error), but WSL2's
utility VM exposes no serial console to the wsl.exe process, so even a booting
kernel's ttyS0 output is not surfaced there.

## 2. Attempt A-control — same cmdline with STOCK kernel (sanity check of the knob)

Same `.wslconfig` (identical kernelCommandLine) but staged bzImage replaced with
stock `wsl2-kernel.bzImage` (sha256 48ed50a0...). Result: `rc=127 elapsed=62s`,
identical `ERROR_TIMEOUT`.

**This is the key negative control:** the stock kernel — proven to boot fine from
the same staging path with a plain `.wslconfig` (447 dmesg lines, RT-FINAL §3.1,
re-confirmed again this session: `wsl -d Ubuntu -- uname -r` -> rc=0 in 13 s with
plain config, and again after cleanup -> `6.18.40.1-microsoft-standard-WSL2`) —
ALSO times out when `kernelCommandLine` is set. Therefore `kernelCommandLine`
itself (any non-empty value, here even one the stock kernel accepts) breaks WSL2
VM creation on this build: WSL 3.0.x passes the command line to its loader and the
stock kernel path with a custom cmdline fails CreateVm. So Attempt A/B cannot be
used to read the patched kernel's console through wsl.exe — the failure mode is
the same with or without the patch when a cmdline is present.

(Second stock control with the attempt-B cmdline `initcall_debug
printk.always_kmsg_dump=y loglevel=8 earlyprintk=... console=...`: also
`ERROR_TIMEOUT` at 62 s. Third control, stock with NO kernelCommandLine at all:
rc=0 in 13 s — boots.)

## 3. Attempt B — initcall_debug + always_kmsg_dump + loglevel=8 (rtB-fit)

`.wslconfig` kernelCommandLine =
`initcall_debug printk.always_kmsg_dump=y loglevel=8 earlyprintk=serial,ttyS0,115200 console=ttyS0,115200`
(staged rtB-fit again, sha256 re-verified). Boot `timeout 150 wsl -d Ubuntu -- true`.

Result: `rc=127 elapsed=61s`, stdout exactly the same 536 B `ERROR_TIMEOUT` block,
stderr empty. **Zero console bytes.** Same as A: no way to observe the patched
kernel's early printk through wsl.exe, and per the control above the cmdline knob
itself is what kills the VM, so this adds nothing beyond A.

## 4. wsl --debug-shell

`wsl --help` lists `--debug-shell` ("Open a WSL2 debug shell for diagnostics
purposes"). Invoked (`timeout 10 wsl --debug-shell < /dev/null`):

```
The system cannot find the file specified.
Error code: Wsl/DebugShell/ERROR_FILE_NOT_FOUND
```

The debug shell requires an additional component not installed on this machine
(it expects a debug kernel/shell image under the WSL install). Not usable here.

## 5. Attempt C — full bzImage header comparison, stock vs rtB-fit

Script: `porting/scripts/hdr_diff_console.py` (run with `python -I`, both files passed
as path arguments). Full output: `porting/reports/hdr_diff_console_out.txt`.

Both files 15377408 B (0xeaa400). Verdict:

- **Every setup-header field is IDENTICAL** — all 39 parsed fields from 0x000
  through 0x268+ report SAME, including `setup_sects=31`, `syssize`, `boot_flag=0xaa55`,
  `jump`, `magic "HdrS"`, `version=0x20f`, `type_of_loader=0`, `loadflags=1`,
  `code32_start=0x100000`, `kernel_alignment=0x1000000`, `relocatable_kernel=1`,
  `xloadflags=0x7b`, `payload_offset=0x2c4`, `payload_length=0xe978ae`,
  `pref_address=0x1000000`, `init_size=0x2a4a000`, `handover_offset=0xe9a1f6`,
  `kernel_info_offset=0xeaa400`-relative value identical.
- Bytes 0x0–0x42c4 (setup header + gap, i.e. everything before the compressed
  payload at file offset 0x42c4) are **byte-identical** between stock and rtB-fit.
- The trailer after the payload (0xe9bb72–end, 59534 B) is **byte-identical** too.
- The ONLY differences are inside the gzip payload (0x42c4–0xe9bb72): 58332 raw
  differing bytes in 5 merged ranges, starting at 0x42cd (inside the deflate stream,
  i.e. the recompressed vmlinux) and the big tail range 0x5f65–0xe9bb72.
- Payload gzip headers: stock `1f8b 08 00 mtime=0 xfl=02 os=03`, patched
  `1f8b 08 00 mtime=0 xfl=02 os=ff` — both valid gzip; both decompress cleanly with
  python gzip to **exactly 43706248 B ELF** (`7f454c46...`), identical ELF headers
  (first 64 B identical; first exact byte diff in the decompressed ELF at 0x60,
  i.e. inside e_entry/e_phoff region of the payload ELF — expected, the payload
  vmlinux was rebuilt).
- Payload markers in decompressed patched ELF: `KP x86` x5, `hello1158` x1,
  `KP1158` x1 (stock: zero).

Conclusion: WSL's loader validates nothing beyond size in the header — there are
NO header-field differences at all between stock and rtB-fit; the image is
byte-identical outside the compressed payload. The `ERROR_TIMEOUT` is therefore not
a header/loader-reject issue (that was the old `E_INVALIDARG`); the patched kernel
is loaded and starts, but the VM never reaches a responsive state within the ~60 s
CreateVm window.

## 6. Attempt D — qemu

`qemu-system-x86_64` / `qemu-system-i386` not on PATH; no `C:\Program Files\qemu`;
no `/c/qemu*`. **qemu absent — skipped** as instructed.

## 7. Cleanup

`.wslconfig` removed (verified absent), `C:\Users\user\apatch-boot-test` removed,
`wsl --shutdown` run, `wsl -l -v` shows Debian (default) + Ubuntu both Stopped.
Post-cleanup sanity: `wsl -d Ubuntu -- uname -r` -> `6.18.40.1-microsoft-standard-WSL2`,
rc=0. Environment restored to stock.

## 8. Findings / most likely hang point

1. **Did early `KP x86` printk appear anywhere? NO.** Across attempt A (earlyprintk
   + console=ttyS0), attempt B (+initcall_debug/always_kmsg_dump/loglevel=8), and
   debug-shell, not a single byte of kernel console output was observable — wsl.exe
   does not expose the utility VM's serial output on its own stdout/stderr, and
   `wsl --debug-shell` is non-functional on this install
   (`Wsl/DebugShell/ERROR_FILE_NOT_FOUND`).
2. **Critical new fact: `kernelCommandLine` in `.wslconfig` itself causes
   `ERROR_TIMEOUT` even for the STOCK kernel.** Stock boots in 13 s with a plain
   `kernel=` config but times out at ~62 s the moment any `kernelCommandLine` value
   is present. So attempts A/B were doubly uninformative: the cmdline knob breaks VM
   creation regardless of kernel. Any future console capture must NOT rely on
   `kernelCommandLine` via `.wslconfig` on WSL 3.0.1.0.
3. **Header fields: ZERO differences.** All setup-header fields (incl. boot_flag,
   type_of_loader, code32_start, payload_offset/length, init_size, handover_offset,
   trailer) are byte-identical between stock and rtB-fit; only the gzip payload
   bytes differ, and both payloads decompress to same-size valid ELFs with the KP
   markers present in the patched one. The HCS size gate is satisfied and the loader
   accepts the image — the hang is inside the patched kernel itself.
4. **qemu: not installed, attempt D skipped.**
5. **Most likely hang point:** the patched payload hooks `start_kernel` (KP1158
   hook); since the image is accepted and the VM starts but never becomes responsive
   within ~60 s, and no console is reachable, the most likely point is the
   earliest payload code — the `KP x86: entry reached (pre-validation)` path at/near
   the start_kernel hook — either hanging (e.g. waiting on something never satisfied
   under WSL2's loader, or an early infinite loop) or faulting before the serial
   console is initialized, so nothing is ever printed. It is NOT a size/header
   rejection (that is disproven) and NOT the kernelCommandLine (that breaks stock
   too, independently). To confirm, the next step needs a console that works without
   kernelCommandLine — e.g. boot rtB-fit under an external hypervisor with serial
   (qemu not installed; could be installed, or use WSL's own `kernelConsole`/debug
   options if present in WSL 3.0.1.0), or add a stage printk that writes to the
   VGA/early memory buffer readable from the debug shell — but on this machine
   `wsl --debug-shell` is unavailable, so external hypervisor capture is the
   practical route.

## 9. Artifacts written this session

- `porting/reports/boot_timeout_console.md` (this file)
- `porting/reports/hdr_diff_console_out.txt` (full header-diff output, attempt C)
- `porting/reports/wslA_output.txt` (attempt A verbatim wsl stdout, null-stripped)
- `porting/scripts/hdr_diff_console.py`, `porting/scripts/write_wslconfig_A.ps1`
  (helpers; no source under test was modified)
