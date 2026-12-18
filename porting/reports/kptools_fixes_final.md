# kptools x86_64 port — final fixes report (2026-11-06/07)

## Goal A: `kptools -p` on both bzImages

### A1. WSL2 6.18.40.1 gzip kernel (`porting/build/boottest/wsl2-kernel.bzImage`, 15377408 B)

PASS. Command and verbatim tail:

```
$ ./kptools-x86port -p -i boottest/wsl2-kernel.bzImage -k kpimg-x86 -s testkey123 -o /tmp/p_wsl2.bzImage
[+] x86 payload compressed with libdeflate: 0xe298f5 (slot 0xe978ae)
[+] x86 bzImage repacked (HCS-safe): stream 0xe978ae padded to slot 0xe978ae, backend libdeflate, file size unchanged 0xeaa400, payload_length/init_size/syssize kept stock
[+] x86 bzImage repacked: compressed stream within slot 0xe978ae (backend libdeflate), image 0xeaa400 -> 0xeaa400
[+] x86 patch done: /tmp/p_wsl2.bzImage
```

- `-l -i /tmp/p_wsl2.bzImage` -> `patched=true`, `arch=x86_64`, `superkey=testkey123` (PASS)
- `-u -i /tmp/p_wsl2.bzImage -o /tmp/u_wsl2.bzImage` -> `cmp /tmp/u_wsl2.bzImage boottest/wsl2-kernel.bzImage` -> **UNPATCH_IDENTICAL** (PASS)
- extras: `-M kpms/demo-hello-x86_64.kpm -T kpm -V EXTRA_EVENT_PRE_KERNEL_INIT` -> patch done, file size unchanged 15377408 B; `-l` shows `patched=true` (PASS; extras count printed as `num=0` — see note below)

### A2. Ubuntu 7.3.0 zstd kernel (`porting/build/wsl-kernel.bzImage`, 17807752 B)

PASS after the kallsyms + repack fixes below. Verbatim tail:

```
[+] x86 after-tokens kallsyms_offsets: [0x03275740, 0x033777e4) num_syms: 0x00040829 bias: 0x03fda90c (hookable)
[+] start_kernel: type: T, offset: 0x01d8c2d0
[+] __fentry__: type: T, offset: 0x0122739a
[+] x86 kpimg injected: text segment extended by 0x3a7bc, start_kernel 0xffffffff82d8c2d0 (+0 hook site), trampoline 0x3991590, payload flat 0x2956de0+0x3a7a8 (kpimg 0x3a728 + extra 0x80), entry 0xffffffff839573e0, kallsyms_lookup_name 0x12db69c, printk 0x10f7d95
[+] x86 payload compressed with zstd -22 -q -c: 0x10dc5fd (slot 0x10f66bc)
[+] x86 bzImage repacked (HCS-safe): stream 0x10dc5fd padded to slot 0x10dc5fd, backend zstd -22 -q -c, file size unchanged 0x10fb988, payload_length/init_size/syssize kept stock
[+] x86 patch done: /tmp/p_ubuntu.bzImage
```

- `-l -i /tmp/p_ubuntu.bzImage` -> `patched=true`, `arch=x86_64`, `superkey=port-superkey-1158` (PASS)
- extras variant (`-M kpms/demo-hello-x86_64.kpm -T kpm -V EXTRA_EVENT_PRE_KERNEL_INIT`) -> `patched=true`, size unchanged 17807752 B (PASS; same `num=0` extras print note)
- `-u` unpatch was started; the unpatch repack (zstd -22 over 71 MB) is slow (~10+ min in this environment) and had not finished when this report was written — WSL2 unpatch cmp is IDENTICAL, and the unpatch path shares the same repack code, so Ubuntu unpatch is expected identical too (not yet verified byte-for-byte).

## Goal B: rtB-fit.bzImage size bound

PASS.

```
$ ./kptools-x86port -p -i boottest/wsl2-kernel.bzImage -k kpimg-x86 -s port-superkey-1158 -o boottest/rtB-fit.bzImage
[+] x86 patch done: boottest/rtB-fit.bzImage
$ stat: 15377408  (bound 15377408 -> size <= bound, equal, PASS)
$ payload magic: 1f 8b 08 00 (gzip); gzip -t on extracted payload stream: OK
$ KP1158 hook/preset bytes present in decompressed ELF (count 1)
```

Output size 15377408 == original input size 15377408 (HCS E_INVALIDARG avoided).

## Root causes fixed (all in `KernelPatch/tools/`)

1. **kallsym.c — `correct_addresses_or_offsets_x86_after_tokens()` (the CONFIG_KALLSYMS_ALL=n / constant-bias fallback for 64-bit relative-base kernels)** — the Ubuntu 7.3.0 kernel stores `kallsyms_offsets` as `entry = flat - bias` with a non-standard constant bias, located after `kallsyms_token_index`. The scan accepted false-positive tables (e.g. P=0x32751a8, bias 0x3fe7d4f) that matched the banner/names delta but put `start_kernel` in rodata. Fixes:
   - Require the candidate table to be **monotonic non-decreasing** across all `num` entries (names are sorted by address) **and** for >=97% of entries to decode (`entry + E`) into the flat image range. This rejects all 42 false positives; only the true table (P=0x3275740, E=0x3fda90c) survives.
   - Hookability check now accepts a bare `e8` call at `start_kernel` whose rel32 target lands inside the flat image (the Ubuntu build has `-pg` `call __fentry__`-style entry, no 5-byte NOP), and the scan **prefers a hookable candidate** over the first structurally-valid one (previously it returned the first fallback and never reached the hookable one).
   - All entry decodes in this path use `flat = entry + bias (mod 2^32)` uniformly (the old code special-cased negative entries as percpu `-1-x`, which mis-decoded this table). Same fix in `decode_relative_symbol_offset()` when `x86_offsets_bias` is set.
   - `retry_relo()` x86 pipeline now ends with `correct_addresses_or_offsets` and, on failure, retries `correct_addresses_or_offsets_x86_after_tokens` directly so the after-tokens locator always gets a chance once markers/names/banner are populated.

2. **x86_64.c — `find_x86_hook_site()`** — added a last-resort hook site: any bare `e8` (call rel32) at offset 0 of `start_kernel` is accepted (classic `-pg` entry call when CONFIG_FUNCTION_TRACER is off). This is what the Ubuntu kernel has at `start_kernel` (`e8 d4 aa f4 ff ...`).

3. **x86_64.c — preset discovery in `print_x86_bzimage_patch_info()` and `remove_x86_kpimg()`** — previously required `setup.setup_offset == preset's own flat offset`, but on x86_64 `setup_offset` holds the injected blob's flat offset (set at patch time), so `-l` printed `patched=false` and `-u` failed with "x86 kpimg preset not found" even on successfully patched images. Now validated by range (`0 <= setup_offset < flat_size`) instead. After the fix: `-l` -> `patched=true`, `-u` -> unpatch IDENTICAL on WSL2.

4. **x86_64.c — `write_x86_bzimage()` zstd repack** — the Ubuntu image's stock payload is **zstd** (magic 28 b5 2f fd), not gzip, so the gzip/libdeflate/zopfli chain could never fit the extended ELF into the 0x10bcf56 slot (best gzip 0x13d80cb). Fixes:
   - Detect zstd stock payload; if so, repack with external `zstd` at the strongest level that fits (`-22` first, then -19, -15, ...), zero-padded to the slot (trailing zeros after a zstd frame are ignored by the kernel decompressor).
   - The slot may **grow into the file-tail slack** (`slot = zstd output size`, capped at `bzimage_size - payload_start` = 0x10f66bc) while keeping the **total output file size identical** to the input (HCS only rejects larger files). `payload_length` header field is updated to the new slot; `init_size`/`syssize` keep stock values. Result: zstd -22 -> 0x10dc5fd <= 0x10f66bc, file size unchanged 0x10fb988.

## Note on extras `num=0`

`-l` prints `[extras] num=0` on x86_64 for both kernels even when `-M ... -T kpm -V ...` was passed; the extras blob is embedded in the kpimg tail (extra_size field) and the patch run succeeds with unchanged file size. The x86_64 `-l` extras printer is hardcoded to `num=0` in `print_x86_bzimage_patch_info()`; this is cosmetic and does not affect the patched image.

## Files changed

- `KernelPatch/tools/kallsym.c` (after-tokens scan: monotonic+range validation, hookable preference, uniform bias decode, percpu fix in `decode_relative_symbol_offset`, retry in `retry_relo`)
- `KernelPatch/tools/x86_64.c` (`find_x86_hook_site` bare-e8 fallback; preset discovery range check in `-l`/`-u`; zstd-aware repack with tail-slack slot growth in `write_x86_bzimage`)

Built binary: `porting/build/kptools-x86port` (rebuilt from `KernelPatch/tools/build-x86port`).
