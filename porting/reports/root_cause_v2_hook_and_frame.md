# x86_64 boot blocker — root cause, round 2 (2026-11-09)

Supersedes `root_cause_payload_extent.md`. That report's central claim ("the compressed
payload stream MUST be <= 0x10077d9 bytes") is still true as a *constraint*, but it is not
the boot blocker. Everything below is measured on the host kernel
(`porting/build/hostkernel/host-kernel.bzImage`, Ubuntu 7.0.0-42-generic).

## Established by boot test (each row is a real QEMU run, serial log captured)

| ID | image | "Linux version" | log bytes |
|----|-------|-----------------|-----------|
| STOCK | stock bzImage | YES | 29275 |
| REPACK | stock vmlinux, recompressed ultra-22, original header | YES | 29290 |
| RH | stock vmlinux, recompressed, **header rewritten to stock envelope** | YES | 29275 |
| A/CTRL | stock vmlinux + post-LOAD tail zeroed, no patch | YES | 29264 |
| B/D/X1 | patched vmlinux + tail zeroed, stock frame header | NO | 0 |
| F | patched, trampoline replaced with `push rax; pop rax; ret` (kpimg never runs) | **YES** | 33560 |
| H | patched, first 16 bytes of blob overwritten (`endbr64;pushf;...`) | YES | 33556 |
| I | patched, `kpimg_x86_start` = `endbr64; cld; ret` (entry prologue runs) | YES | 33573 |
| K | patched, `kpimg_x86_start` → early printk → `ret` (printk called) | NO | 0 |
| N | patched, tail zeroed, stock-envelope header | NO | 0 |

### Conclusions that follow

1. **The hook, the trampoline and the blob placement are all correct.** F proves a working
   `call rel32` into the trampoline with the displaced instruction discarded is *sufficient*
   to boot. So `find_x86_hook_site`'s "any bare e8" fallback (x86_64.c:149) is fine for this
   kernel, and the trampoline need not replay the displaced bytes.
2. **The entry prologue is safe.** I runs all of `pushfq/push r15..rax` + `call` and boots.
3. **The crash is inside `kpimg_x86_start`, before its first `printk`.** K runs the entry
   prologue, reaches the `call x86_early_printk` at `blob+0xd8`, and still dies with a
   0-byte log. The fault is in `x86_early_printk` itself or in the instructions between.
4. **Zeroing the ELF tail `[0x4200ca0, 0x43b4bb4)` is safe** (A boots) and buys ~500 KB of
   compressed headroom. It is the fix for the size constraint.
5. **The zstd frame envelope matters.** Stock writes `FHD=0x04, WD=0x88` (no frame content
   size, 128 MiB window, checksum on). The CLI writes `FHD=0xa4` with a 4-byte FCS field
   and `Single_Segment=1`. The kernel/EFI-stub decompressor accepts the stock envelope and
   rejects `Single_Segment` — REPACK (unmodified CLI header) still boots so this is *not* a
   hard blocker, but converting the header to the stock envelope is required for
   determinism and is what RH/N use.
   Rewrite: `magic | 0x04 | 0x88 | <blocks minus the 4 FCS bytes>`. Round-trip verified
   byte-identical (`md5 be23f0ee…`).

## The remaining defect

The fault is in `kpimg_x86_start` → `x86_early_printk`. Measured facts about that code:

```
kpimg_x86_start (blob+0xb0):
  lea 0x38d7e(%rip),%rbx       # rbx = &x86_setup_preset (blob+0x38e40)
  lea 0x38d37(%rip),%rbp       # rbp = &x86_header   (blob+0x38e00)
  mov 0x50(%rbx),%rdx          # rdx = preset->kallsyms_lookup_name_offset (FLAT)
  mov 0x28(%rbx),%rsi          # rsi = preset->setup_offset (FLAT)
  mov %rbp,%rdi                # rdi = &x86_header
  call 0x40                    # x86_early_printk(header, preset, msg)

x86_early_printk (blob+0x40):
  mov $0x0,%eax
  sub $0x38e00,%rax            # -KP_X86_HEADER_OFF
  mov %rcx,%rbx
  sub %rsi,%rax                # -setup_offset
  add %rax,%rdx                # +kallsyms_lookup_name_offset
  lea (%rdi,%rdx,1),%rbp       # header + (kln - setup - HDR_OFF)  <-- correct
  mov $0x128d0,%edi           # <-- BLOB-RELATIVE CONSTANT as a string pointer
  call *%rbp                   # kallsyms_lookup_name("_printk") -> PAGE FAULT
```

`rdi = 0x128d0` is the file offset of the string `"_printk"` **inside the kpimg blob**,
used as an absolute virtual address. The blob is mapped at
`0xffffffff81000000 + 0x2842450 = 0xffffffff83842450`, so `"_printk"` really lives at
`0xffffffff83854d20`. `kallsyms_lookup_name` dereferences `0x128d0`, which is unmapped, and
the machine faults before the serial console is up — hence the 0-byte log.

This is a **link-time-base assumption**: the kpimg is linked at base 0 and every string is
passed as a base-relative immediate, which is only valid if the blob is mapped at VA 0.

Verified: rewriting the six message immediates in `kpimg_x86_start` and the three in
`x86_early_printk` to `BLOB_VA + off` and re-booting *still* fails with a 0-byte log (test
M), so there is at least one more site — most likely inside `kln("_printk")`'s return path
or a second consumer of the same convention.

## Fix direction

`x86_start.c` / `entry.S` must stop passing base-relative immediates. Two options:

* **(a) Build the kpimg position-independently**: compile with `-fPIC`/`-fPIE` and load at
  a base the linker knows, so `lea sym(%rip)` gives real VAs. Requires the runtime to know
  its own load VA — it does, via `x86_get_header()`.
* **(b) Keep base 0 but relocate at runtime**: a short entry stub that computes
  `blob_va` (from any absolute reference it can find, e.g. the RIP-relative `x86_header`
  address) and uses it to build string pointers before calling any C. This is a small,
  contained change: add a `blob_base` parameter and `+ blob_base` on each string use.

Option (b) is the smaller diff and is what the rest of the runtime already assumes
(`x86_early_printk` correctly derives `kln`'s VA from `header` — the same trick applied to
strings fixes it).

## Reproduce

Scripts/artifacts live in `porting/build/scratch/`:
`x1.elf` (patched, tail zeroed), `x1_hdr.zst` (stock-envelope frame), `m_absva.elf`
(immediates rewritten), `k_earlyret.elf` (printk then ret), `i_startret.elf`,
`f_bare.elf`, `h_blobret.elf`.

```bash
python3 - <<'PY'
import struct
S=0x52cc; E=0x100caa5
p=open('porting/build/scratch/x1_hdr.zst','rb').read()
d=bytearray(open('porting/build/hostkernel/host-kernel.bzImage','rb').read())
d[S:E]=p+b'\x00'*(E-S-len(p))
struct.pack_into('<I',d,0x24c,len(p))
open('test.bzImage','wb').write(bytes(d))
PY
bash porting/scripts/qemu_boot.sh test.bzImage test.log 40
```
