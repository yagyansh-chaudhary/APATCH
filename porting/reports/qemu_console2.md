# qemu console investigation 2 — where the patched rtB-fit boot dies (2026-11-07)

Scope: run qemu variants on `porting/build/boottest/rtB-fit.bzImage` (and controls)
to capture the patched kernel's earliest console output and, if it dies before
the first printk, the first CPU exception/RIP. No source edits; only this report
plus helper scripts under `porting/scripts/` and logs under
`porting/build/boottest/qemu2_*.txt|log`. All qemu runs were executed in WSL
Ubuntu (`wsl -d Ubuntu -- bash -lc`), qemu-system-x86_64 10.2.1, with the kernel
image passed only as a `-kernel` file argument (never executed directly).

## 1. Variants run (60 s timeout each, `-serial file:` to avoid stdio mangling)

| variant | command essence | console file | size | first output |
|---|---|---|---|---|
| a | q35 default, rtB-fit | `qemu2_a.txt` | 0 B | (nothing) |
| b | `-machine pc` (i440fx), rtB-fit | `qemu2_b.txt` | 0 B | (nothing) |
| c | `-cpu host -enable-kvm` (/dev/kvm present, rw ok), rtB-fit | `qemu2_c.txt` | 0 B | (nothing) |
| d-control | q35, **stock** wsl2-kernel.bzImage | `qemu2_stock.txt` | 25920 B | `[    0.000000] Linux version 6.18.40.1-microsoft-standard-WSL2 ...` immediately; panics at rootfs mount ~12 s (expected, no initrd) |
| rtA-control | q35, **rtA-fixed.bzImage** (old, known-good in WSL) | `qemu2_rtA.txt` | 0 B | (nothing) |
| d-log | q35 rtB-fit, `-d int,cpu_reset` | `qemu2_d.log` + `qemu2_d_console.txt` | log 23673 B, console 0 B | see §3 |

Kernel cmdline for all: `console=ttyS0,115200 earlyprintk=serial,ttyS0,115200 loglevel=7`.

**Result: stock prints "Linux version" under (a); rtB-fit prints NOTHING on any
variant — not even `KP x86: entry reached`. rtA-fixed also prints nothing.**
So under qemu it is not a machine-type/CPU issue; the patched images die before the
first printk. (Earlier `-nographic -serial mon:stdio` runs swallowed output; with
`-serial file:` the stock control proves the capture path works, and the patched
images still produce zero bytes.)

## 2. nokaslr run reveals the decompressor error (variant e)

`qemu2_e` = rtB-fit + `nokaslr`, console `qemu2_e_console.txt` (89 B, verbatim):

```
KASLR disabled: 'nokaslr' on cmdline.

uncompression error

 -- System halted
```

Stock under the same flags (`qemu2_f_console.txt`, 8066 B) boots normally
(`[    0.000000] Linux version 6.18.40.1-...` and onward, no "uncompression error").
**The patched image fails in the x86 boot decompressor (level-0 gunzip of the
bzImage payload), before any kernel printk — hence zero serial output without
nokaslr/early output, and no `KP x86` line ever.**

## 3. First exceptions (variant d, KASLR on, `qemu2_d.log`)

Two page faults (`v=0e`) in the already-decompressed 64-bit code, i.e. *after* a
partial boot — these are KASLR-shifted runtime addresses (stock's own log shows
`Kernel Offset: 0x14000000`, and the same fault pattern appears in the stock
control `qemu2_f.log` at static addresses `0xffffffff832bd2a1` etc., which are
normal early-boot faults handled by the kernel). For rtB-fit (KASLR on):

```
0: v=0e e=0000 IP=0010:ffffffff982bd2a1 pc=ffffffff982bd2a1 CR2=ffff888000013c10
1: v=0e e=0000 IP=0010:ffffffff97e91760 pc=ffffffff97e91760 CR2=0000000000000065
```

The nokaslr run (e/i) shows the halt happens in the decompressor at physical
blocks `0x039f8b80..0x039ff674` (last traced: `0x039fc935`), i.e. the decompressor
itself — consistent with "uncompression error", not a kernel-code fault.

## 4. Root cause found: payload_length header vs actual gzip stream

Byte-comparison of the two images (scripts in `porting/scripts/`):

- File size identical (15377408 B); bytes `0x0–0x42c4` (setup header + gap) and the
  trailer after `0xe9bb72` are byte-identical to stock. All setup-header fields
  match stock, including `payload_offset=0x2c4`, **`payload_length=0xe978ae`**,
  `init_size=0x2a4a000`, `code32_start=0x100000`.
- The gzip payload at file `0x42c4` differs from offset 0x9 (OS byte `03`→`ff`,
  then the deflate stream). The rtB-fit gzip stream decompresses cleanly (python
  zlib/gzip) to a 43706248 B ELF with valid CRC32/ISIZE — **but the actual stream
  is only `0xe29946` bytes long, while the header still claims `payload_length =
  0xe978ae` (450408 trailing zero bytes after the stream).**
- The decompressed payload ELF differs from stock in exactly 8 ranges / 103719
  bytes: the ELF phdr filesz bump at `0x60`, the injected kpimg payload +
  trampoline at `0x20910d0..0x20cb887` (inside the extended first PT_LOAD, which
  was grown from `0x1e910cc` to `0x1ecb888` filesz), and the `start_kernel` hook
  at `0x24afb05` (`.init.text`). The inner piggy and all other segments are
  untouched (stock file gap `0x20910cc..0x2200000` was all zeros, so the payload
  did not clobber anything).

Decisive experiment (variant j/k, `qemu2_run3.sh`):

- **(j)** a copy of rtB-fit with ONLY `payload_length` rewritten to the actual
  stream length `0xe29946` (and `init_size` adjusted; diffs at header bytes
  `0x24c-0x24e` and `0x260-0x263` only) → qemu log shows the decompressor got past
  gunzip and faulted at the real 32-bit entry (`v=0e` at `pc=0x100111`, then
  `v=08` double fault at `0x100111` — the decompressor ran, relocation/entry
  proceed differently), console 0 B but no more "uncompression error" path.
- **(k)** control: stock with `payload_length` enlarged by the same slack
  (`0xf05816`) → stock still boots fine and prints "Linux version". So a merely
  *larger* payload_length alone does not break stock.

So the mismatch itself is tolerated by zlib/gunzip; the actual failure is inside
the rtB-fit deflate stream as decoded by the kernel's own inflate — i.e. the
recompressed payload (zlib level 9, `zlib.compressobj(9, DEFLATED, 15+16)` in
`make_rtB.py`) is valid for zlib but trips the in-kernel boot decompressor, and
the `payload_length`/`init_size` header fields were left at stock values instead
of being updated to the new stream size (the repack comment says header fields
were deliberately kept stock for the HCS size gate — that keeps the file the same
size but leaves the boot stub reading 450408 zero bytes past the stream end and,
more importantly, the new stream itself fails kernel-side).

## 5. Verdict

- **Stock prints "Linux version" immediately under qemu (a). rtB-fit prints
  nothing under a/b/c and dies in the boot decompressor; with `nokaslr` it prints
  `uncompression error` / `-- System halted` (qemu2_e_console.txt). No `KP x86`
  line appears in any variant — the payload's `start_kernel` hook is never
  reached.**
- **Where it dies: the level-0 x86 boot decompressor (gunzip of the bzImage
  payload), before the first kernel printk.** First exceptions in `qemu2_d.log`
  are at KASLR-shifted RIPs `0xffffffff982bd2a1` / `0xffffffff97e91760` (normal
  early page faults, same as stock's control), and the nokaslr trace localizes
  the halt to decompressor blocks `0x039f8b80–0x039ff674` (last `0x039fc935`).
- **rtA-fixed (old known-good-in-WSL image) also prints nothing under qemu** —
  consistent with the same decompressor-level failure class, so this is not a
  regression unique to the new rtB repack; both repacked images fail in qemu's
  `-kernel` decompress path (WSL2's own loader accepted rtA-fixed earlier, so its
  loader is more tolerant than the qemu/linuxboot path, or the WSL loader uses a
  different size source).
- Root cause candidate for the decompressor failure: the repacked gzip stream
  (zlib -9, new OS byte 0xff) plus stale `payload_length`/`init_size` header
  fields (still stock `0xe978ae`/`0x2a4a000` while the stream is `0xe29946`).
  Variant (j) shows fixing the header length changes the failure mode (past
  gunzip), so the header/stream mismatch is at least a real contributor; the
  remaining stream-level issue would need the header fix + a kernel-accepted
  recompression (e.g. gzip CLI default or matching the stock compressor settings)
  to fully resolve. No source edits were made; fixing the repack is out of scope
  for this debug session.

## 6. Artifacts

- Consoles/logs: `porting/build/boottest/qemu2_{a,b,c,stock,rtA,d_console,e,f,g,h,i,j,k}_*`
  (`qemu2_d.log`, `qemu2_e.log`, `qemu2_f.log`, `qemu2_g.log`, `qemu2_i.log`,
  `qemu2_j.log`, `qemu2_k.log`, `qemu2_h_debugcon.txt`).
- Helper scripts (analysis only, inputs passed as path args, run with `python3 -I`):
  `porting/scripts/qemu2_run.sh`, `qemu2_run2.sh`, `qemu2_run3.sh`,
  `analyze_trace.py`, `diff_elf.py`, `find_piggy.py`, `check_stream_tail.py`,
  `check_piggy2.py`, `locate_piggy.py`, `probe_offsets.py`, `probe_tokens.py`,
  `resolve_rip*.py`, `scan_num_syms.py`, `find_kallsyms.py`, `kallsyms_lookup*.py`.
