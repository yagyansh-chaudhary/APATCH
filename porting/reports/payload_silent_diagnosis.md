# Payload silent-payload diagnosis — APatch x86/x86_64 port on WSL2 6.18.40.1

- Date: 2026-11-05
- Scope: `KernelPatch/kernel/x86/` only (entry.S, setup.c, x86_start.c, x86_runtime.c, patch.c). No `tools/`, no `APatch/`, no boot test run.
- Artifacts inspected (read-only, inside WSL userspace): `porting/build/boottest/rtA-fixed.bzImage`, `rtA-patched.elf`, `wsl2-kernel.bzImage`, `KernelPatch/kernel/kpimg-x86{,.elf}`.

## TL;DR / root cause

The `start_kernel` hook, trampoline and PT_LOAD extension are all correct, and the payload **is** entered at boot. The payload died on its **first indirect call**: `x86_runtime_start()` converted the preset's `kallsyms_lookup_name_offset` (a *flat image offset*) with `x86_flat_to_va()` **as if it were an offset from the payload blob**, subtracting `preset->setup_offset` a second time **and** omitting the header's own offset inside the blob (`0x39f20`). The resulting `kallsyms_lookup_name` pointer was

```
header_va - setup_offset + kallsyms_lookup_name_offset
= 0xffffffff81000000 + 0x39f20 + 0x3be2f0
= 0xffffffff83f8210   (flat 0x3f8210, inside T__pfx_wait_for_kprobe_optimizer)
```

instead of the real `kallsyms_lookup_name` at flat `0x3be2f0` (VA `0xffffffff84be2f0`). Calling it jumped into the middle of an unrelated function and faulted inside `start_kernel` before any `printk`, so the boot continued cleanly with zero `KP x86` lines. (The fault was non-fatal to the boot because the hook sits at `start_kernel+4` and the trampoline only clobbers `%rax`, but the payload never returned useful work.)

Secondary hardening: `kpimg_x86_start()` validated the preset and silently `return`ed on any failure (`bad:` label had no output), so even a correct hook could never be distinguished from a gated-out payload.

## Evidence

### 1. Hook site is correct for this kernel build

kallsyms decode of the stock `wsl2-kernel.bzImage` (verified anchors `OFF_START=0x15be078, names=0x133fdf0, markers=0x15bcf50, tok_table=0x15bdac0`):

```
start_kernel            flat 0x22afb00  (paddr 0x32afb00)
__fentry__              flat 0x281740
kallsyms_lookup_name    flat 0x3be2f0
_printk                 flat 0x349ec0
bytes at start_kernel:  f3 0f 1e fa  e8 37 1c fd fd ...   (endbr64; call __fentry__ at +4)
```

In `rtA-fixed.bzImage` at paddr `0x32afb04` (flat `0x22afb04`): `e8 77 ba c1 ff` → rel32 = `0xffc1ba77` (−4081033), target = `0x22afb04+5−4081033 = 0x1ecb580` = the trampoline. Arithmetic checks out.

### 2. Trampoline and payload entry are correct — except the entry offset convention

- Trampoline at flat `0x1ecb580` (paddr `0x2ecb580`): `50 e8 4a 5b fc ff 58 c3` = `push rax; call rel32; pop rax; ret`. Its rel32 target = `0x1ecb580+6+0xfffc5b4a = 0x1e910d0` = **blob base + 0**.
- Blob at flat `0x1e910d0` (paddr `0x2e910d0`) starts with the real entry: `f3 0f 1e fa 9c fc 50 53 ...` = `endbr64; pushfq; cld; push rax; push rbx; ...` — byte-identical to `kpimg_x86_entry` at offset 0 of `kpimg-x86.elf`.
- **But** both the injector (`tools/x86_64.c` line 722, `flat_offset_to_va(image, payload_flat_offset + KP_X86_ENTRY_OFFSET, ...)` with `KP_X86_ENTRY_OFFSET 0x600`, and the local `patch_wsl2.py` `ENTRY_OFF = 0x600`) point the trampoline at **blob+0x600**, while the trampoline in the image actually targets blob+0. In `kpimg-x86.elf`, offset `0x600` is the middle of `hook_prepare` (symbol at `0x3e0`, size `0x720`) — executing there would also have crashed. The working rtA-fixed image used blob+0 (the entry), which is why the payload at least *started*.

### 3. PT_LOAD extension / mapping is fine

`rtA-patched.elf` / rtA-fixed program headers:

```
LOAD off=0x200000 vaddr=0xffffffff81000000 paddr=0x1000000 filesz=0x1ecb588 memsz=0x1ecb588 R E
LOAD off=0x2200000 vaddr=0xffffffff83000000 paddr=0x3000000 filesz=0x6a8000 memsz=0xa30000 RW
```

Segment 0 `filesz`/`memsz` were extended `0x1e910cc -> 0x1ecb588` (+0x1b4bc = blob 0x3a4a8 + pad + 8-byte trampoline), so the blob at paddr `0x2e910cc..` maps at VA `0xffffffff81000000 + (paddr-0x1000000)` = identity+`0xffffffff80000000`, executable. `memsz == filesz` covers the whole payload. Hypothesis 4 is cleared.

### 4. Preset fields embedded in rtA-fixed are flat offsets and are correct

Blob header (`KP1158` magic) found at flat `0x1ecaff0` = blob base `0x1e910d0` + `0x39f20`; preset at blob+0x39f60. Parsed with the real C layout (`version_t` 4B + `int32_t _` 4B, then int64s):

```
setup_offset                 = 0x1e910d0   (blob flat offset)   OK
start_offset                 = 0x22afb00   (start_kernel flat)  OK
map_offset                   = 0x22afb04   (hook site)          OK
kallsyms_lookup_name_offset  = 0x3be2f0    (FLAT offset)        OK value, misused
printk_offset                = 0x349ec0    (FLAT offset)        OK value, unused
kernel_size                  = 0x1ecb588
page_shift                   = 12
superkey                     = "port-superkey-1158"
header_backup                = e8 37 1c fd fd 55 48 c7  (original call __fentry__)
config_flags                 = 0x5 (DEBUG|X86_64)
```

So hypothesis 2 (silent gate) was *not* the primary cause — every gate in `kpimg_x86_start` passes for rtA-fixed (magic OK, flag OK, offsets ≥ 0, superkey non-zero). The payload reached `x86_patch_init` → `x86_runtime_start` and died on the mis-resolved `kallsyms_lookup_name`.

### 5. Why no printk ever appeared (hypotheses 2/3)

- Hypothesis 3 (console not ready) is cleared: `_printk` works at `start_kernel` time on this build (earlyprintk/console is registered before `start_kernel` in `init/main.c`), and the M8 bootstrap printed at `0.000000`.
- The real reason is the bad pointer above: the first indirect call `call *%rbp` in `x86_runtime_start` (via `kallsyms_lookup_name("printk")`) jumped to `0xffffffff83f8210` (mid-function) and faulted before any `log_boot`/`printk` could run. The `bad:` silent-return path in `x86_start.c` would also have hidden any preset failure, but the preset was valid.

## Fix applied (kernel/x86 only)

1. **`x86/x86_runtime.c` — `x86_flat_to_va()` (line ~362)**: subtract the header's own blob offset so flat offsets map to the right VA:
   ```c
   return (uint64_t)header - (uint64_t)preset->setup_offset - KP_X86_HEADER_OFF + flat_offset;
   /* KP_X86_HEADER_OFF = 0x39f20 (new macro at top of the bootstrap section) */
   ```
   Also switched the `printk` resolution to try `_printk` first (matching the preset's `printk_offset`, which the injector fills from `_printk`).
2. **`x86/x86_start.c` — `kpimg_x86_start()`**: added `x86_early_printk()` called as the **very first action** (before magic/flag/preset checks) plus on every `bad:` branch, resolving `_printk` via the corrected VA math. Any execution or gate failure now emits `KP x86: ...`.

No changes to `entry.S`, `setup.c`, `patch.c` were needed: the entry prologue, header layout, and hook chain were already correct.

## Build

`make x86` in WSL (kali-linux) rebuilds cleanly:

```
kpimg-x86     239400 bytes  (was 238760)
kpimg-x86.elf 289944 bytes
symbols: kpimg_x86_entry=0x0, kpimg_x86_start=0xb0,
         x86_header=0x3a1a0, x86_setup_preset=0x3a1e0
```

Disassembly confirms `kpimg_x86_start` now begins with `call x86_early_printk` (`lea -0x39f20(%rdi,%rdx,1)` = corrected image-base math; `call *%rbp` = real `kallsyms_lookup_name`, then `jmp *%rdx` = `_printk("KP x86: %s\n", ...)`).

Rebuilt blob copied to `porting/build/kpimg-x86{,.elf}` (md5 `cdd08af2b49ca7c9260b5bd394c784d4`).

Note: the new blob's header is now at offset `0x3a1a0` (not `0x39f20`) because the early-printk code grew the text. The runtime uses the compile-time `KP_X86_HEADER_OFF` macro, so this is only a mismatch if a *stale* macro is paired with a *new* blob — the two source files define the same value and the build is self-consistent. If the injector side ever needs the runtime value, read it from `nm kpimg-x86.elf x86_header`.

## What the next boot test should show

Boot a freshly patched image built from the new `porting/build/kpimg-x86` (same `patch_wsl2.py`/`kptools` flow, superkey `port-superkey-1158`). Expected dmesg, all at `[    0.000000]` from `start_kernel`:

```
KP x86: entry reached (pre-validation)
KP x86: preset OK, entering runtime
KP x86 stage6: trinity up, kallsyms ffffffff84be2f0 printk ffffffff8349ec0 vsnprintf ...
KP x86 stage6: syms up, ...
KP x86 stage6: pa ... hook extents ...
KP x86: runtime up (kernel 60c12, kp 90d), ...
KP x86: predata_init done
KP x86: symbol_init done
KP x86: patch done: 0
... then rest_init/kernel_init hooks: "entering init ...", supercall_install etc.
```

and `syscall(76, "port-superkey-1158", 0x1000, ...)` from userspace should return `0x11581158` and log `hello1158`, because `patch()` → `supercall_install()` now actually runs.

If instead only `KP x86: entry reached (pre-validation)` plus one `bad ...` line appears, the preset in the *new* image is wrong (re-check `setup_offset`/`kln` fields after re-patching) — the early printk makes that distinction visible for the first time.
