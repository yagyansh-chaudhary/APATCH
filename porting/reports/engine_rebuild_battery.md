# Engine rebuild verification + static battery (x86 / x86_32 port)

Date: 2026-11-04 (UTC)
Host: WSL2 kali-linux (Linux 6.18.40.1-microsoft-standard-WSL2 x86_64)
Toolchain: gcc (Debian 16.2.0-1) 16.2.0, GNU ld (Binutils for Debian) 2.47
Note: `cmake`, `gcc-i686-linux-gnu`, `binutils-i686-linux-gnu` packages are NOT installed and
passwordless sudo is unavailable; not needed — the kernel Makefile builds both x86 targets with
host `gcc` (`-m64` for x86, `-m32` for x86_32, multilib works) and `ld -m elf_x86_64/elf_i386`.
No `i686-linux-gnu-gcc-16` symlink was required: `X86_32_CC ?= gcc` and `-m32` is sufficient.

## 1. Rebuild verification (KernelPatch/kernel)

Commands run in WSL:

```
cd "/mnt/c/Users/user/Desktop/apatch/APATCH PORT/KernelPatch/kernel"
make clean
make x86        # exit 0
make x86_32     # exit 0
```

Result sizes (identical to the pre-existing Nov 4 19:11/19:13 binaries in both
`KernelPatch/kernel/` and `porting/build/`):

| Artifact        | Size (bytes) | Rebuilt sha256 (kernel/)                  | Pre-build sha256 (porting/build/)         |
|-----------------|--------------|-------------------------------------------|-------------------------------------------|
| kpimg-x86       | 238760       | 30851f54b6c913f561843cdfb32ab9935a3970c8fedba03a8458ce4e4d7e6735 | 5834c0d0b2aad0ed02838c49eeb566e90a00e236c02cb88e28a92e24735ef500 |
| kpimg-x86.elf   | 289256       | (6 bytes differ, timestamp string only)   | 289256 bytes                              |
| kpimg-x86_32    | 502656       | 801ef43287aae069f0b75679589863ee215f48980606f10e4c3b4b0487400bae | 74bbd9a51d88e73c66f5ce68fab71fe94688defa1ca99c22d83961af1176ddfc |
| kpimg-x86_32.elf| 541336       | (6 bytes differ, timestamp string only)   | 541336 bytes                              |

Reproducibility finding: clean rebuild reproduces the exact same sizes, and the only differing
bytes between the fresh rebuild and the Nov 4 19:11/19:13 binaries are 6 bytes of an embedded
build-timestamp string (`22:55:06` vs `19:11:43` / `19:13:xx`, "Nov 4 2026" — the `__DATE__ __TIME__`
macro in the payload). No code/data differences. Therefore the binaries in
`KernelPatch/kernel/` and `porting/build/` are current vs source.

Build hygiene: 0 errors in both logs; warnings only (377 in x86 log, 367 in x86_32 log —
predominantly `-Wunused-parameter` / `-Wunused-function` in shared patch/ sources, plus the
expected `LOAD segment with RWX permissions` linker warning for the freestanding payload).

`make x86` / `make x86_32` run the `hdr` target which copies `patch/include/uapi -> ../user`,
`../version -> ../user`, `include/preset.h -> ../tools/`; verified `tools/preset.h` was already
byte-identical, so no files outside `kernel/` were modified by the rebuild. No kernel/ source
fixes were needed.

Git status after rebuild: only `KernelPatch/kernel/kpimg-x86_32` shows modified (the 6 timestamp
bytes vs the committed binary); `kpimg-x86` matches the committed copy exactly.

## 2. Static battery (/tmp/apatch-battery)

Tool under test: `porting/build/kptools-linux-x86_64` (ELF 64-bit x86-64, sha256
a54176ac54d071bbbc3e8b95e16ee2fa878fc6f1db0c2a9f39b46e19d2e9a571, 1233880 B).
kpimg: `porting/build/kpimg-x86` (238760 B, sha256 5834c0d0...).
UNTRUSTED input (path-as-arg only, never executed): `porting/build/wsl-kernel.bzImage`
(17807752 B, sha256 54f0f98f..., Linux 7.3.0-10-generic Ubuntu x86_64 bzImage,
payload ZSTD-compressed at 0x52cc, len 0x10bcf56, decompressed vmlinux ELF 0x43c14dc).
KPM: `porting/build/kpms/demo-hello-x86_64.kpm` (3976 B, sha256 9ceee74c...).

### Step A — patch `-p -i wsl-kernel.bzImage -k kpimg-x86 -s testkey123 -o patched.bzImage`
FAIL (exit 255). Key verbatim output:

```
[+] bzimage magic: 55 ffffffaa ffffffeb 6a at offset 0x1fe
[+] setup_sects=39, protected_start=0x5000, payload_offset=0x2cc, payload_length=0x10bcf56
[-] .../x86_64.c:163/gzip_decompress(); decompress x86 payload failed: -3
[+] gzip decompression failed, trying ZSTD...
[+] zstd_decompress: decompressed size=0x43c14dc
[+] elf magic: 7f 45 4c 46
[+] x86 bzImage payload: 0x52cc+0x10bcf56, ELF: 0x43c14dc, flat: 0x4000000, phys: 0x1000000, virt: 0xffffffff81000000
[+] linux_banner offset: 0x18000e0 / 0x1a01380   (kernel 7.3.0)
[+] kallsyms_token_table offset: 0x01dbfe08 ... kallsyms_names offset: 0x01a0147c
[?] find approximate kallsyms_offsets error
[+] fallback to kallsyms_addresses scan
[+] approximate kallsyms_addresses range: [0x031304c8, 0x031afa38) count: 0x0000feae
[?] can't find kallsyms_num_syms, try: 0x0000fea4
[-] .../kallsym.c:941/correct_addresses_or_offsets_by_banner(); correct address or offsets error
[?] no linux_banner, CONFIG_KALLSYMS_ALL=n
[-] .../x86_64.c:1086/inject_x86_kpimg_with_extra(); cannot resolve x86 start_kernel
EXIT=255
```

Positive finding: kptools DOES have zstd support and successfully decompressed the
zstd payload (gzip tried first, failed with -3, then zstd succeeded: decompressed
size=0x43c14dc, ELF magic found). The failure is later, in kallsyms resolution:
`correct_addresses_or_offsets_by_banner()` errors out and `start_kernel` cannot be
resolved on this Ubuntu 7.3.0 kernel. No `patched.bzImage` was produced.

### Step B — list `-l -i patched.bzImage`
NOT RUN (no patched image exists): `open file patched.bzImage - No such file or directory`, exit 2.

### Step C — unpatch `-u -i patched.bzImage -o unpatched.bzImage`
NOT RUN (no patched image): same `No such file or directory`, exit 2.

### Step D — `cmp wsl-kernel.bzImage unpatched.bzImage`
NOT RUN: `unpatched.bzImage` does not exist, `CMP_EXIT=2`.

### Step E — patch with extras `-M demo-hello-x86_64.kpm -T kpm -V EXTRA_EVENT_PRE_KERNEL_INIT`
FAIL (exit 255), same root cause as Step A:
`inject_x86_kpimg_with_extra(); cannot resolve x86 start_kernel`.
List on the (nonexistent) output: exit 2.

### Step F — re-patch already-patched image
NOT RUNNABLE: input `patched.bzImage` doesn't exist (Step A failed), exit 2.
Behavior on an actually-patched image therefore not observed in this run.

### Step G — patch 64-bit bzImage with kpimg-x86_32 (expect rejection)
PASS (correctly rejected), exit 255, no output file produced:
```
[-] /home/yash/build/a1/KernelPatch/tools/patch.c:571/patch_update_x86(); kpimg is not an x86_64 payload
EXIT=255
(no output file produced)
```
The 32-bit kpimg is rejected against the 64-bit bzImage with an explicit arch-mismatch error.

### Step H — sanity `-l -i wsl-kernel.bzImage` (unpatched original)
PASS, exit 0:
```
[kernel]
Linux version 7.3.0-10-generic (buildd@lcy02-amd64-108) (x86_64-linux-gnu-gcc (Ubuntu 15.3.0-4ubuntu1) 15.3.0, GNU ld (GNU Binutils for Ubuntu) 2.47) #10-Ubuntu SMP PREEMPT_DYNAMIC  (Ubuntu 7.3.0-10.10-generic 7.3.0)
patched=false
EXIT=0
```

## 3. Pass/fail table

| Step | Command | Result | Key output |
|------|---------|--------|------------|
| Rebuild x86 | `make x86` | PASS (exit 0) | kpimg-x86 = 238760 B; 0 errors |
| Rebuild x86_32 | `make x86_32` | PASS (exit 0) | kpimg-x86_32 = 502656 B; 0 errors |
| Reproducibility | cmp vs Nov 4 binaries | PASS | same sizes; only 6 bytes of embedded `__DATE__ __TIME__` differ |
| A | `-p -i wsl-kernel.bzImage -k kpimg-x86 -s testkey123 -o patched.bzImage` | FAIL (255) | zstd decompress OK (0x43c14dc); `kallsym.c:941 correct address or offsets error`; `x86_64.c:1086 cannot resolve x86 start_kernel` |
| B | `-l -i patched.bzImage` | N/A (exit 2) | no patched image produced |
| C | `-u -i patched.bzImage -o unpatched.bzImage` | N/A (exit 2) | no patched image produced |
| D | `cmp wsl-kernel.bzImage unpatched.bzImage` | N/A (exit 2) | unpatched.bzImage missing |
| E | `-p ... -M demo-hello-x86_64.kpm -T kpm -V EXTRA_EVENT_PRE_KERNEL_INIT` | FAIL (255) | same `cannot resolve x86 start_kernel` |
| F | re-patch patched.bzImage | N/A (exit 2) | patched.bzImage missing |
| G | `-p -i wsl-kernel.bzImage -k kpimg-x86_32 ...` | PASS — correctly rejected (255) | `patch.c:571 kpimg is not an x86_64 payload`; no output file |
| H | `-l -i wsl-kernel.bzImage` | PASS (exit 0) | prints banner, `patched=false` |

## 4. Findings for other workstreams

1. kptools-codecs: zstd IS supported — the WSL bzImage's zstd payload decompresses fine
   (gzip attempted first, fails -3, falls back to zstd successfully). Not a codec gap.
2. kptools-kallsyms (main blocker): on Ubuntu 7.3.0-10-generic (kernel 7.3, CONFIG_KALLSYMS_BASE_RELATIVE
   64-bit), `correct_addresses_or_offsets_by_banner()` at kallsym.c:941 fails
   ("correct address or offsets error", retried 3x), so `start_kernel` is never resolved and
   injection aborts at x86_64.c:1086. Steps A/C/D/E/F all blocked behind this. Needs a
   kallsyms workstream fix (likely kallsyms_offsets relative-base handling for 6.x/7.x kernels).
3. Arch guard works: 32-bit kpimg against 64-bit bzImage rejected explicitly at patch.c:571.
4. Engine rebuild itself is healthy: both targets build clean (warnings only), byte-stable
   modulo build timestamp; the Nov 4 19:11/19:13 payloads in kernel/ and porting/build/ are
   current vs source. No kernel/ fixes were required.
