# Static Verification Audit — x86/x86_64 Kernel Payloads

**Date:** 2026-10-30
**Scope:** `KernelPatch/kernel/kpimg-x86.elf` (ELF64, EM_X86_64) and `KernelPatch/kernel/kpimg-x86_32.elf` (ELF32, EM_386), plus sources under `KernelPatch/kernel/`.
**Method:** `readelf -h/-S/-l/-r`, `nm -u/--defined-only`, `objdump -d` (full disassembly of both payloads), `grep` over sources. No source files modified.

---

## Check 1 — KASLR safety (position independence)

### 1a. Relocations
**PASS (both).** `readelf -r` on both ELFs reports:
```
There are no relocations in this file.
```
Zero `R_X86_64_64` / `R_X86_64_32` / `R_386_32` absolute relocations anywhere, executable sections included. The linker scripts (`kpimg-x86.lds`, `kpimg-x86_32.lds`) link at `. = 0x0` with `-nostdlib -static -no-pie`, and the build keeps the relocation section empty, so every reference was resolved at link time to a rel32/RIP-relative displacement.

### 1b. Disassembly scan — x86_64 (`kpimg-x86.elf`, 21,655 lines of disassembly)
**PASS.**
- All 306 indirect calls (`call *...`) go through RIP-relative pointers into the `.kp.symbol` kfunc table or registers: `call *0x37c39(%rip)  # 39ca0 <kallsyms_lookup_name>`. 163 use a register loaded from a RIP-relative slot.
- All direct `call`/`jmp` are rel32 to link-time symbols (`call 90 <kpimg_x86_start>`); none are absolute.
- Pure-absolute memory operands (no base register, no `%rip`) in `.text`: **only 2 instructions**, both the COM1 serial-port debug store at `x86_runtime_start+0xcd` (`x86/x86_runtime.c:396-403`):
  ```
  204d: c6 04 25 f8 03 00 00   movb $0x52,0x3f8      # 'R' to COM1 (I/O port, not memory-mapped VA)
  2055: 48 c7 04 25 f8 03 00 00 41 00 00 00  movq $0x41,0x3f8
  ```
  `0x3f8` is an I/O port address encoded as a moffs operand — hardware-fixed, not KASLR-dependent. Not a kernel-VA leak.
- All 34 `movabs` with ≥9-hex-digit immediates are data constants, not addresses: page-table masks `0xffff888000000000`/`0xffffffffff000` (direct-map base + PTE mask in `pgtable_entry`/`pgtable_phys`), poison values `0xdead000000000122`/`0xdead000000000100` (list poisoning in `write_kstorage`/`remove_kstorage`/`unload_module`), hash constants `0x9e3779b97f4a7c15`, magic `0xac4b504d52`, string immediates. The 32 lines objdump decodes as garbage (`movabs 0xa000000000000005,%al` at `0x11e58+`) are `.cold` section data misdecoded as code — the preceding bytes are `ud2`, i.e. unreachable exception-table data in `commit_common_su.cold`, not executed instructions.
- 2,350 register-based memory operands and all RIP-relative operands are position-independent by construction.

### 1c. Disassembly scan — x86_32 (`kpimg-x86_32.elf`, 15,666 lines)
**FAIL (with mitigation noted).** i386 has no RIP-relative addressing, so `-fno-pic` code references its own globals via **absolute disp32 (mod=00, rm=101) operands**: 797 raw-byte matches, 261 pure-absolute memory operands in `.text` after filtering (221 `mov`, 30 `movswl`, 23 `push`, 14 `movzwl`, 10 `cmp`, 2 `lea`, plus `call *0x...` indirect calls through absolute function-pointer slots: 232 of them). All point inside the payload image itself (272 unique in-image addresses, all ≤ `0xc75bc` = end of the single `PT_LOAD`; e.g. `mov 0xba9ec,%eax` = `printk` pointer, `call *0xbce5c` = kfunc slot, `lea 0x7a0c0,%ecx` = `x86_32_header` at `.setup.header`, `lea 0x7a100,%esi` = `x86_32_setup_preset`). Affected functions include `hook`, `load_module_ex`, `handle_supercmd`, `resolve_current`, `su_cred`, `predata_init`, `x86_32_runtime_start`, etc.
- **Root cause:** `X86_32_CFLAGS` uses `-fno-pic -fno-pie` (Makefile:42-44). On x86_64 the same flag is harmless because GCC still emits RIP-relative `lea` for `&symbol` (the Makefile comment at line 49-51 acknowledges this), but on i386 `-fno-pic` emits absolute `disp32` for every global reference.
- **Why it may still work:** the injector (`tools/x86_32.c` `inject_x86_32_kpimg_with_extra`, ~line 700-780) places the payload at a *fixed flat offset* inside the kernel's executable PT_LOAD and records `setup->setup_offset = payload_flat_offset`. On i386, kernel text is mapped at the fixed `PAGE_OFFSET 0xc0000000` + phys (no KASLR of the text base on classic i386; `CONFIG_RANDOMIZE_BASE` on x86-32 randomizes only the direct-map/page-offset, not the kernel text VA). So `kernel_va + flat_offset` is deterministic and the absolute refs resolve correctly **as long as the payload lands at the VA corresponding to its link address 0 plus the text base** — i.e. the payload must be linked at 0 and mapped at `0xc0000000 + payload_flat_offset`, which matches `kernel_va = 0xc0000000` in `x86_32_runtime.c:292` and `flat_offset_to_va_32` in tools. There is **no self-relocation pass** in the 32-bit payload (no code walks its own image adding a delta; `link_base_addr`/`runtime_base_addr` are set but never used to fix up .text refs), so correctness depends entirely on the injector's VA math being exact. This is fragile: any mismatch between link base (0) and the runtime mapping base (e.g. a kernel with a non-0xc0000000 text mapping or randomized base) turns all 261 sites into wild accesses. The 64-bit payload does not have this problem (RIP-relative everywhere + explicit `symbol->addr - link_base_addr + runtime_base_addr` fixup in `base/symbol.c:109`).
- No absolute operands point at *kernel* VAs (`0xc0000000+` text, `0xff800000+`): the only such constants are immediates (`mov $0xc0000000,%eax` at `0xebe/0xec3` — the PAGE_OFFSET *value*, not an address operand) and data masks.

---

## Check 2 — Undefined symbols (self-containment)

**PASS (both).**
```
$ nm -u kpimg-x86.elf      → (no output, rc=0)
$ nm -u kpimg-x86_32.elf   → (no output, rc=0)
```
Zero undefined symbols in both payloads. 1,106 defined symbols (x86_64) / 1,037 (x86_32). Kernel services are **not** linked — they are runtime-resolved function pointers exported through the `.kp.symbol` table and fixed up at boot:
```
nm kpimg-x86.elf:    39c98 B printk   39ca0 B kallsyms_lookup_name   39c90 B vsnprintf   39ca8 B kallsyms_on_each_symbol
nm kpimg-x86_32.elf: ba9ec B printk   ba9f0 B kallsyms_lookup_name   ba9e8 B vsnprintf   ba9f4 B kallsyms_on_each_symbol
```
176 (x86_64) / 208 (x86_32) `__kp_symbol_*` entries in `.kp.symbol`, resolved via `base/symbol.c` `symbol_init()` (`symbol->addr = symbol->addr - link_base_addr + runtime_base_addr`) and `base/predata.c` / `base/predata_x86_32.c` / `base/symbols_x86_32.c` `KP_EXPORT_SYMBOL` lists. `kallsyms_lookup_name` itself is resolved from the preset flat offset in `x86/x86_runtime.c:391` (`header - setup_offset + kallsyms_lookup_name_offset`) and in `x86_32/x86_32_runtime.c` (`(char*)preset + preset->kallsyms_lookup_name_offset`).

---

## Check 3 — Entry point

**PASS (both).**
- Both ELFs: `Type: EXEC`, `Entry point address: 0x0`; `ENTRY(kpimg_x86_entry)` / `ENTRY(kpimg_x86_32_entry)` in the lds; `nm` confirms `0000000000000000 T kpimg_x86_entry` and `00000000 T kpimg_x86_32_entry`, both in `.entry.text` placed first in `.text` by the linker script.
- x86_64 first bytes at 0x0: `f3 0f 1e fa` = **`endbr64`** (CET IBT-safe), then `pushf; cld; push` all 15 GPRs, serial banner, `call 90 <kpimg_x86_start>`, pops, `ret`. Matches `x86/entry.S`.
- x86_32 first bytes at 0x0: `fc` (cld) `60` (pusha) `9c` (pushf) `06 1e 0f a0 0f a8` (push es/ds/fs/gs), segment setup `mov $0x10,%ax`, serial banner to 0x3F8, `call kpimg_x86_32_start` — the ia32 entry stub per `x86_32/entry.S`. No endbr needed (no IBT on 32-bit); `-fcf-protection=none` used for the 32-bit build.

---

## Check 4 — Trampoline / hook engine

**PASS (both), with one size discrepancy noted.**
- **5-byte `jmp rel32` patch write:** x86_64 `x86/hook.c:638` `dst5[0] = 0xe9;` + disp32 in `x86_put_jmp_rel32`; visible in the binary at `hook_prepare`: `c6d: c6 43 40 e9  movb $0xe9,0x40(%rbx)` and `d0e: c6 44 33 50 e9  movb $0xe9,0x50(%rbx,%rsi,1)` + `d13: mov %eax,0x51(...)` (rel32). Install path: `hook_install` → `x86_write_text(hook->origin_addr, hook->tramp_insts, X86_CALL_PATCH_SIZE=5)` (hook.c:697). x86_32 `x86_32/hook.c:329-334` `x86_32_put_jmp_rel32` (`dst5[0]=0xe9`), patch written via `x86_write_text((uint32_t)hook->origin_addr, patch, 5)` (hook.c:387), plus jump-back `0xe9` at trampoline end (hook.c:373).
- **CR0.WP bypass:** x86_64 `x86_write_text` at 0x1700: `mov %cr0,%r8; test $0x10000,%r8d; ... and $0xfffffffffffeffff,%rax; mov %rax,%cr0` (clears WP bit 16), byte-copy loop, `cpuid`, restore `mov %r8,%cr0`. x86_32 `x86_32/hook.c:39-45` same via `movl %%cr0`.
- **Hook arena:** x86_64: `x86_hook_arena` at `0x1ea30`, size `0x18000` = **96 KiB** (`X86_HOOK_ARENA_SIZE (96<<10)` in `x86/hook.c:545`), plus `x86_hook_regs[64]` (0x900) — all folded into `.data` by the lds (`*(.data.*)`), so the named `.data.x86_hook` section doesn't appear as its own header but the bytes are in the blob. **Discrepancy:** `porting/PORTING_PLAN.md` §Phase 3 says "512KB hook arena in `.data.x86_hook`"; the actual x86_64 arena is 96 KiB. x86_32: `x86_32_hook_arena` at `0x7a630` in `.bss`, size **`0x40000` = 256 KiB** (plus separate `x86_rox_arena` 256 KiB at 0x36cb0 and `x86_rw_arena` 128 KiB at 0x16cb0 in `.data`). So the "512 KiB" plan number matches neither binary exactly (96 KiB / 256 KiB + 384 KiB rox/rw).
- **Transit templates copy-safe:** all direct `jmp`s inside `.transit0/4/8/12.text` and `.fp_transit.text` are short local jumps within the template; all calls out of transit code are indirect (`call *%rax` etc.) — verified in both ELFs. Relocation of E8/E9 rel32 inside copied prologues is handled (`X86_RELO_REL32` rewrite in `hook_prepare`, `x86_32_relocate_insns`/`x86_32_apply_relocs`).

---

## Check 5 — Syscall wiring

**PASS with one finding.**
- `patch/include/uapi/scdefs.h`: `__NR_supercall` = **45** (`__aarch64__`), **76** (`__x86_64__`), **92** (`__i386__`). **The task expected 351 for x86_32; the kernel-side header uses 92.** However the app-side copy `APatch/app/src/main/cpp/uapi/scdefs.h:21-29` says "x86: 351 (truncate)" and defines `__NR_supercall 351` for the 32-bit branch — so **the two scdefs.h copies disagree for i386 (92 vs 351)**. Note 92 on i386 is `chown` and 351 on i386 is `getdents64`-era… actually i386 nr 92 = chown, nr 351 does not exist in mainline i386 table (table ends ~355; 351 = `getdents64`? no — 220 is getdents64; 351 is beyond the classic table / in the `x32`-adjacent range). The kernel-side comment says "i386: 92" which collides with `chown` — this needs reconciliation before the 32-bit supercall can work; on x86_64, 76 = `truncate` is correct (verified against syscall_64.tbl per PORTING_PLAN).
- `supercall_install()` is called in the chain: `x86/patch.c:116` and `x86_32/patch.c:106` inside `before_rest_init`, after `syscall_dispatch_init()` (hook.c comment: dispatcher must precede supercall_install).
- `patch/common/supercall.c:278-280`: `case SUPERCALL_HELLO: logki(SUPERCALL_HELLO_ECHO "\n"); return SUPERCALL_HELLO_MAGIC;` — HELLO echo present, hooked via `hook_syscalln_override(__NR_supercall, 6, before, 0, 0)` (supercall.c:445).
- **x86_32 caveat:** `patch/common-x86_32/supercall.c:165-170` is a **stub** — `supercall_install(void) { log_boot("supercall_install: x86_32 stub\n"); return 0; }`. It dispatches `supercall_cmds[]` only if registered; nothing registers them, so on x86_32 the supercall is currently a no-op (returns -ENOSYS path unreachable). HELLO echo is NOT implemented on x86_32 yet.

---

## Check 6 — x86_32 specifics

**PASS.**
- `patch/module-x86_32/relo.c` handles `R_386_32`, `R_386_PC32`, `R_386_GOT32`, `R_386_PLT32` in both `do_reloc` and `apply_relocate`/`apply_relocate_add` switches (lines 17-22, 44-52, 76-84).
- `patch/module-x86_32/module.c:41`: `elf_check_arch(x) ((x)->e_machine == EM_386)`; `module.h`/`relo.h` define Elf32 types.
- `patch/include-x86_32/syscall.h:48-60`: 32-bit syscall args read via `struct pt_regs *regs` → `args = (uint32_t *)&regs->ebx` (pt_regs fields ebx/ecx/edx/esi/edi/ebp/eax/orig_eax per `linux/arch/x86/include/asm-x86_32/ptrace.h`), `syscall_argn/set_syscall_argn/syscall_argn_p` map onto that array. Correct for the i386 pt_regs layout.

---

## Check 7 — Section layout / size

**PASS.**

x86_64 `kpimg-x86.elf` (file 286,976 B):
```
.text 0x0-0x18358 (99,160 B, AX) | .eh_frame | .transit0/4/8/12.text | .fp_transit.text
.data 0x1c300-0x39630 (incl. 96 KiB hook arena + .kp.symbol table)
.setup.header 0x39640 (0x40) | .setup.preset 0x39680 (0x548) | .bss 0x39be0 (0x10440)
1 PT_LOAD: filesz 0x39bc8 = 236,488 B, memsz 0x4a020 = 303,136 B, RWE, vaddr 0
```
`kpimg-x86` (stripped blob) = 236,488 B — matches the LOAD filesz exactly.

x86_32 `kpimg-x86_32.elf` (file 539,860 B):
```
.text 0x0-0xfc16 (64,534 B, AX) | .eh_frame | .transit0/4/8/12.text
.data 0x14e20-0x7a0a8 (0x65288 = 414,344 B: includes 256 KiB rox + 128 KiB rw arenas)
.setup.header 0x7a0c0 (0x40) | .setup.preset 0x7a100 (0x500) | .bss 0x7a600 (0x4cfbc, incl. 256 KiB hook arena)
1 PT_LOAD: filesz 0x7a600 = 501,248 B, memsz 0xc75bc = 816,572 B, RWE, vaddr 0
```
`kpimg-x86_32` (stripped) = 501,248 B — matches. Both payloads are single-segment, base 0, contiguous — the injector just needs a hole of ≥ filesz (plus trampoline) inside the kernel's executable PT_LOAD gap; the preset records `setup_offset`, `x86_orig_text_filesz`, `x86_extended_size` for unpatch.

---

## Summary table

| # | Check | x86_64 | x86_32 |
|---|-------|--------|--------|
| 1 | KASLR safety (relocs + disasm) | **PASS** — 0 relocs, 0 absolute memory refs except COM1 `0x3f8` I/O port | **FAIL** — 0 relocs, but 261 absolute disp32 self-refs + 232 absolute indirect calls in .text; relies on fixed 0xc0000000 text mapping, no self-reloc pass |
| 2 | Undefined symbols | **PASS** — `nm -u` empty | **PASS** — `nm -u` empty |
| 3 | Entry | **PASS** — entry 0, `endbr64` + push-all stub | **PASS** — entry 0, ia32 `cld;pusha` stub |
| 4 | Hook engine (5-byte jmp, CR0.WP, arena) | **PASS** — `movb $0xe9`+rel32 write, CR0.WP clear/restore, arena 96 KiB (plan said 512 KiB — mismatch) | **PASS** — same, arena 256 KiB in .bss (+384 KiB rox/rw in .data) |
| 5 | Syscall wiring | **PASS** — `__NR_supercall` 76, `supercall_install` in chain, HELLO echo implemented | **PARTIAL** — header says 92 but app says 351 (mismatch); `supercall_install` is a stub, HELLO not implemented |
| 6 | x86_32 reloc/pt_regs | n/a | **PASS** — R_386_32/PC32/GOT32/PLT32, EM_386, pt_regs->ebx arg mapping |
| 7 | Section layout / size | **PASS** — 1 LOAD, 236,488 B filesz / 303,136 B memsz @0 | **PASS** — 1 LOAD, 501,248 B filesz / 816,572 B memsz @0 |

## Absolute-relocation offenders (Check 1)
- **x86_64: none.** No `R_X86_64_64` relocs; no absolute memory operands except the two COM1 serial stores (`movb $0x52,0x3f8` / `movq $0x41,0x3f8` at `x86_runtime_start+0xcd`, source `x86/x86_runtime.c:396-403`) — I/O port 0x3F8, not a KASLR-sensitive VA.
- **x86_32: 261 pure-absolute memory operands + 232 `call *0x...` in `.text`, all pointing at payload-internal addresses ≤ 0xc75bc.** Heaviest functions: `resolve_current` (21), `su_cred` (18), `x86_32_restore_cpu_state` (15), `predata_init` (13), `commit_common_su` (11), `resolve_task_offset`/`resolve_cred_offset` (10 each), `load_module_ex` (10), `handle_supercmd` (7), `x86_32_runtime_start` (6). Examples: `mov 0xba9ec,%eax` (printk ptr), `call *0xbce5c` (kfunc slot), `lea 0x7a0c0,%ecx` (x86_32_header), `lea 0x7a100,%esi` (x86_32_setup_preset). No kernel-VA absolute operands found (0xc0000000+ appears only as an immediate *value*).
