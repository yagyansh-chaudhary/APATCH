/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * x86_64 inline hook engine for the KernelPatch payload.
 *
 * Mirrors base/hook.c (arm64): the first instructions of the target function
 * are relocated into a per-hook buffer that jumps back, and the function
 * entry is patched with a jmp rel32 into the per-chain transit. The transit
 * is a copy of one of the _transit0/4/8/12 templates below, preceded by a
 * tiny stub that loads the hook_chain_t pointer into %r10 (the arm64 engine
 * uses x16 the same way). The templates are plain C functions written to be
 * safe to copy:
 *   - no external calls: every call is indirect through the chain,
 *   - no RIP-relative data: everything lives on the stack or the chain,
 *   - no red zone (-mno-red-zone), no SSE (-mgeneral-regs-only),
 *   - no stack protector; endbr64 is retained for IBT-safe indirect callbacks,
 *   - r10 is reserved with -ffixed-r10 so argument shuffling cannot clobber
 *     the chain pointer before current_inline_hook_chain() reads it.
 */

#include <hook.h>
#include <log.h>
#include <symbol.h>
#include <stdint.h>
#include <stddef.h>

/* the payload's <linux/string.h> routes memcpy/memset through kfunc pointers
 * that the runtime resolves via kallsyms at boot; the hook engine must work
 * before that initialization, so it uses private implementations. */
static void *x86_memcpy(void *dst, const void *src, size_t n)
{
    uint8_t *d = dst;
    const uint8_t *s = src;
    while (n--) *d++ = *s++;
    return dst;
}

static void *x86_memset(void *dst, uint8_t v, size_t n)
{
    uint8_t *d = dst;
    while (n--) *d++ = v;
    return dst;
}

#define memcpy x86_memcpy
#define memset x86_memset

/* the freestanding payload stdint.h does not provide the limit macros */
#define X86_INT32_MIN (-2147483647LL - 1)
#define X86_INT32_MAX 2147483647LL

/* ------------------------------------------------------------------ */
/* Text write-protection bypass                                       */
/* ------------------------------------------------------------------ */

static inline uint64_t x86_read_cr0(void)
{
    uint64_t val;
    __asm__ volatile("movq %%cr0, %0" : "=r"(val));
    return val;
}

static inline void x86_write_cr0(uint64_t val)
{
    __asm__ volatile("movq %0, %%cr0" : : "r"(val) : "memory");
}

/* x86 has coherent I/D caches; a serializing instruction after the store
 * is enough to order the code modification. */
static inline void x86_text_sync(void)
{
    unsigned int a, b, c, d;
    __asm__ volatile("cpuid" : "=a"(a), "=b"(b), "=c"(c), "=d"(d) : : "memory");
}

void x86_write_text(uint64_t addr, const void *bytes, int len)
{
    uint64_t cr0 = x86_read_cr0();
    if (cr0 & 0x10000ull) {
        x86_write_cr0(cr0 & ~0x10000ull);
        memcpy((void *)addr, bytes, len);
        x86_text_sync();
        x86_write_cr0(cr0);
    } else {
        memcpy((void *)addr, bytes, len);
        x86_text_sync();
    }
}

/* ------------------------------------------------------------------ */
/* Minimal x86_64 instruction decoder                                 */
/*                                                                     */
/* Decodes the encodings compilers emit in kernel function prologues.  */
/* Returns len>=0 on success and fills relo/relo_off for the two forms */
/* that need displacement fixups when copied (E8/E9 rel32 branches and */
/* RIP-relative ModRM disp32). len<0 means "not understood": the hook   */
/* is refused with HOOK_BAD_RELO, never mis-assembled.                 */
/* ------------------------------------------------------------------ */

enum x86_relo_kind
{
    X86_RELO_NONE = 0,
    X86_RELO_REL32,  /* E8/E9: target must stay absolute after the copy */
    X86_RELO_RIPREL, /* ModRM mod=00 rm=101: RIP-relative disp32 */
};

struct x86_insn
{
    int len;
    enum x86_relo_kind relo;
    int relo_off; /* byte offset of disp32 within the instruction */
};

static int x86_is_legacy_prefix(uint8_t op)
{
    switch (op) {
        case 0x66:
        case 0x67:
        case 0x2e:
        case 0x3e:
        case 0x26:
        case 0x36:
        case 0x64:
        case 0x65:
        case 0xf0:
        case 0xf2:
        case 0xf3:
            return 1;
        default:
            return 0;
    }
}

/* ModRM helpers: returns displacement length, or -1 for RIP-relative
 * (caller handles that case), or -2 for an unsupported encoding. */
static int x86_modrm_disp(uint8_t modrm, uint8_t *next_has_sib)
{
    uint8_t mod = modrm >> 6;
    uint8_t rm = modrm & 7;
    *next_has_sib = 0;

    if (mod == 3) return 0;
    if (mod == 0 && rm == 5) return -1; /* RIP-relative disp32 */
    if (rm == 4) {
        *next_has_sib = 1; /* SIB byte follows; its base is what matters */
        return 0;          /* the caller must parse the SIB for base=101 */
    }
    if (mod == 1) return 1;
    if (mod == 2) return 4;
    return 0;
}

static int x86_sib_disp(uint8_t modrm, uint8_t sib)
{
    uint8_t mod = modrm >> 6;
    if ((sib & 7) == 5 && mod == 0) return 4; /* [disp32] via SIB base */
    if (mod == 1) return 1;
    if (mod == 2) return 4;
    return 0;
}

static struct x86_insn x86_decode_one(const uint8_t *code)
{
    struct x86_insn in = { -1, X86_RELO_NONE, 0 };
    const uint8_t *p = code;

    /* endbr64 first: its 0xf3 byte is otherwise consumed as a prefix */
    if (code[0] == 0xf3 && code[1] == 0x0f && code[2] == 0x1e && code[3] == 0xfa) {
        in.len = 4;
        return in;
    }

    /* legacy prefixes */
    int prefixes = 0;
    int prefix_66 = 0;
    while (x86_is_legacy_prefix(p[0])) {
        if (p[0] == 0x66) prefix_66 = 1;
        if (p[0] == 0x67) return in; /* address-size override changes ModRM meaning: refuse */
        p++;
        if (++prefixes > 4) return in;
    }

    /* REX */
    int rexw = 0;
    if ((p[0] & 0xf0) == 0x40) {
        rexw = (p[0] & 8) != 0;
        p++;
    }

    uint8_t op = p[0];
    p++;

    /* rel32 branches: the only relocatable forms we accept */
    if (op == 0xe8 || op == 0xe9) {
        in.len = (int)(p - code) + 4;
        in.relo = X86_RELO_REL32;
        in.relo_off = (int)(p - code);
        return in;
    }

    /* short branches / loops: refuse (cannot express the target after copy) */
    if ((op >= 0x70 && op <= 0x7f) || op == 0xeb) return in;

    /* single-byte, no operands */
    switch (op) {
        case 0x50 ... 0x5f: /* push/pop reg */
        case 0x90:          /* nop */
        case 0xc3:          /* ret */
        case 0xcc:          /* int3 */
        case 0xf4:          /* hlt */
            in.len = (int)(p - code);
            return in;
        case 0xc2: /* ret imm16 */
            in.len = (int)(p - code) + 2;
            return in;
        case 0x68: /* push imm32 (imm16 with 66) */
            in.len = (int)(p - code) + (prefix_66 ? 2 : 4);
            return in;
        case 0x6a: /* push imm8 */
            in.len = (int)(p - code) + 1;
            return in;
        default:
            break;
    }

    /* mov reg, imm */
    if (op >= 0xb8 && op <= 0xbf) {
        in.len = (int)(p - code) + (rexw ? 8 : (prefix_66 ? 2 : 4));
        return in;
    }
    if (op >= 0xb0 && op <= 0xb7) {
        in.len = (int)(p - code) + 1;
        return in;
    }

    /* two-byte opcodes: conservative whitelist of forms seen in prologues */
    if (op == 0x0f) {
        uint8_t op2 = p[0];
        p++;
        int two_byte_has_modrm = 0;
        switch (op2) {
            case 0x1e:      /* endbr/nop-endbr family with other prefixes */
                two_byte_has_modrm = 1;
                break;
            case 0x1f:      /* multi-byte NOP */
            case 0x40 ... 0x4f: /* cmovcc */
            case 0x90 ... 0x9f: /* setcc */
            case 0xaf:      /* imul r,rm */
            case 0xb6:
            case 0xb7:
            case 0xbe:
            case 0xbf: /* movzx/movsx */
                two_byte_has_modrm = 1;
                break;
            case 0x05: /* syscall */
            case 0x0b: /* ud2 */
            case 0x31: /* rdtsc */
                break;
            case 0xc8 ... 0xcf: /* bswap reg: no ModRM */
                break;
            default:
                return in; /* not whitelisted: refuse */
        }
        if (two_byte_has_modrm) {
            uint8_t modrm = p[0];
            p++;
            uint8_t has_sib = 0;
            int disp = x86_modrm_disp(modrm, &has_sib);
            if (disp == -2) return in;
            if (has_sib) {
                uint8_t sib = p[0];
                p++;
                disp = x86_sib_disp(modrm, sib);
            }
            if (disp == -1) {
                in.relo = X86_RELO_RIPREL;
                in.relo_off = (int)(p - code);
                disp = 4;
            }
            if (disp < 0) return in;
            p += disp;
        }
        in.len = (int)(p - code);
        return in;
    }

    /* one-byte opcodes with ModRM */
    int has_modrm = 0;
    int imm = 0;
    int has_imm = 0;
    if (op <= 0x3f && (op & 7) <= 3) {
        /* ALU r/m,r and r,r/m families: 00-03, 08-0B, 10-13, ..., 38-3B (cmp).
         * The (op & 7) <= 3 test alone excludes the segment/prefix ops at
         * x6, x7, xE, xF and routes the AL,imm forms to the branches below. */
        has_modrm = 1;
    } else if (op <= 0x3f && (op & 7) == 4) {
        /* ALU AL,imm8: no ModRM (e.g. 3C cmp al,imm8) */
        in.len = (int)(p - code) + 1;
        return in;
    } else if (op <= 0x3f && (op & 7) == 5) {
        /* ALU r/m,imm via ModRM is 80/81/83; the x5 forms are AL,imm */
        in.len = (int)(p - code) + (prefix_66 ? 2 : 4);
        return in;
    } else {
        switch (op) {
            case 0x69:
                has_modrm = 1;
                imm = prefix_66 ? 2 : 4;
                has_imm = 1;
                break;
            case 0x6b:
                has_modrm = 1;
                imm = 1;
                has_imm = 1;
                break;
            case 0x80:
            case 0x82:
            case 0x83:
            case 0xc0:
            case 0xc1:
                has_modrm = 1;
                imm = 1;
                has_imm = 1;
                break;
            case 0x81:
                has_modrm = 1;
                imm = prefix_66 ? 2 : 4;
                has_imm = 1;
                break;
            case 0x84:
            case 0x85:
            case 0x86:
            case 0x87:
            case 0x88:
            case 0x89:
            case 0x8a:
            case 0x8b:
            case 0x8d:
            case 0x8f:
                has_modrm = 1;
                break;
            case 0xc6:
                has_modrm = 1;
                imm = prefix_66 ? 2 : 4;
                has_imm = 1;
                break;
            case 0xc7:
                has_modrm = 1;
                imm = prefix_66 ? 2 : 4;
                has_imm = 1;
                break;
            case 0xfe:
            case 0xff:
                has_modrm = 1;
                break;
            case 0xf6:
                has_modrm = 1;
                imm = 1;
                has_imm = 1;
                break;
            case 0xf7:
                has_modrm = 1;
                imm = prefix_66 ? 2 : 4;
                has_imm = 1;
                break;
            default:
                return in; /* unknown one-byte opcode: refuse */
        }
    }

    uint8_t modrm = p[0];
    p++;
    uint8_t has_sib = 0;
    int disp = x86_modrm_disp(modrm, &has_sib);
    if (disp == -2) return in;
    if (has_sib) {
        uint8_t sib = p[0];
        p++;
        disp = x86_sib_disp(modrm, sib);
    }
    if (disp == -1) {
        in.relo = X86_RELO_RIPREL;
        in.relo_off = (int)(p - code);
        disp = 4;
    }
    if (disp < 0) return in;
    p += disp;
    if (has_imm) p += imm;

    in.len = (int)(p - code);
    return in;
}


/* ------------------------------------------------------------------ */
/* Transit templates                                                    */
/*                                                                     */
/* Plain C functions, safe to copy (see file header). The chain pointer */
/* arrives in %r10 from the stub emitted by hook_chain_prepare.         */
/* ------------------------------------------------------------------ */

static inline hook_chain_t *current_inline_hook_chain(void)
{
    hook_chain_t *chain;
    __asm__ volatile("movq %%r10, %0" : "=r"(chain) : : "memory");
    return chain;
}

typedef uint64_t (*transit0_func_t)(void);
typedef uint64_t (*transit4_func_t)(uint64_t, uint64_t, uint64_t, uint64_t);
typedef uint64_t (*transit8_func_t)(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t);
typedef uint64_t (*transit12_func_t)(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t,
                                      uint64_t, uint64_t, uint64_t, uint64_t);

#define TRANSIT_DISPATCH_BEGIN(chain_var)                        \
    hook_chain_t *chain_var = current_inline_hook_chain();       \
    if (!chain_var) return 0;                                    \
    hook_fargs12_t fargs;                                        \
    fargs.chain = chain_var;                                     \
    fargs.skip_origin = 0;                                       \
    fargs.local.data0 = 0;                                       \
    fargs.local.data1 = 0;                                       \
    fargs.local.data2 = 0;                                       \
    fargs.local.data3 = 0;                                       \
    fargs.local.data4 = 0;                                       \
    fargs.local.data5 = 0;                                       \
    fargs.local.data6 = 0;                                       \
    fargs.local.data7 = 0;                                       \
    fargs.ret = 0;

#define TRANSIT_RUN_BEFORES(chain_var)                                     \
    for (int32_t i = 0; i < chain_var->chain_items_max; i++) {             \
        if (chain_var->states[i] != CHAIN_ITEM_STATE_READY) continue;      \
        hook_chain12_callback func = chain_var->befores[i];                \
        if (func) func(&fargs, chain_var->udata[i]);                       \
    }

#define TRANSIT_RUN_AFTERS(chain_var)                                      \
    for (int32_t i = chain_var->chain_items_max - 1; i >= 0; i--) {        \
        if (chain_var->states[i] != CHAIN_ITEM_STATE_READY) continue;      \
        hook_chain12_callback func = chain_var->afters[i];                 \
        if (func) func(&fargs, chain_var->udata[i]);                        \
    }

uint64_t __attribute__((section(".transit0.text"))) __attribute__((__noinline__)) _transit0(void)
{
    TRANSIT_DISPATCH_BEGIN(chain)
    TRANSIT_RUN_BEFORES(chain)
    if (!fargs.skip_origin) {
        transit0_func_t origin_func = (transit0_func_t)chain->hook.relo_addr;
        fargs.ret = origin_func();
    }
    TRANSIT_RUN_AFTERS(chain)
    return fargs.ret;
}

void __attribute__((section(".transit0.text"))) __attribute__((__noinline__)) _transit0_end_marker(void)
{
    __asm__ volatile("");
}

uint64_t __attribute__((section(".transit4.text"))) __attribute__((__noinline__))
_transit4(uint64_t arg0, uint64_t arg1, uint64_t arg2, uint64_t arg3)
{
    TRANSIT_DISPATCH_BEGIN(chain)
    fargs.arg0 = arg0;
    fargs.arg1 = arg1;
    fargs.arg2 = arg2;
    fargs.arg3 = arg3;
    TRANSIT_RUN_BEFORES(chain)
    if (!fargs.skip_origin) {
        transit4_func_t origin_func = (transit4_func_t)chain->hook.relo_addr;
        fargs.ret = origin_func(fargs.arg0, fargs.arg1, fargs.arg2, fargs.arg3);
    }
    TRANSIT_RUN_AFTERS(chain)
    return fargs.ret;
}

void __attribute__((section(".transit4.text"))) __attribute__((__noinline__)) _transit4_end_marker(void)
{
    __asm__ volatile("");
}

uint64_t __attribute__((section(".transit8.text"))) __attribute__((__noinline__))
_transit8(uint64_t arg0, uint64_t arg1, uint64_t arg2, uint64_t arg3, uint64_t arg4, uint64_t arg5, uint64_t arg6,
          uint64_t arg7)
{
    TRANSIT_DISPATCH_BEGIN(chain)
    fargs.arg0 = arg0;
    fargs.arg1 = arg1;
    fargs.arg2 = arg2;
    fargs.arg3 = arg3;
    fargs.arg4 = arg4;
    fargs.arg5 = arg5;
    fargs.arg6 = arg6;
    fargs.arg7 = arg7;
    TRANSIT_RUN_BEFORES(chain)
    if (!fargs.skip_origin) {
        transit8_func_t origin_func = (transit8_func_t)chain->hook.relo_addr;
        fargs.ret =
            origin_func(fargs.arg0, fargs.arg1, fargs.arg2, fargs.arg3, fargs.arg4, fargs.arg5, fargs.arg6, fargs.arg7);
    }
    TRANSIT_RUN_AFTERS(chain)
    return fargs.ret;
}

void __attribute__((section(".transit8.text"))) __attribute__((__noinline__)) _transit8_end_marker(void)
{
    __asm__ volatile("");
}

uint64_t __attribute__((section(".transit12.text"))) __attribute__((__noinline__))
_transit12(uint64_t arg0, uint64_t arg1, uint64_t arg2, uint64_t arg3, uint64_t arg4, uint64_t arg5, uint64_t arg6,
           uint64_t arg7, uint64_t arg8, uint64_t arg9, uint64_t arg10, uint64_t arg11)
{
    TRANSIT_DISPATCH_BEGIN(chain)
    fargs.arg0 = arg0;
    fargs.arg1 = arg1;
    fargs.arg2 = arg2;
    fargs.arg3 = arg3;
    fargs.arg4 = arg4;
    fargs.arg5 = arg5;
    fargs.arg6 = arg6;
    fargs.arg7 = arg7;
    fargs.arg8 = arg8;
    fargs.arg9 = arg9;
    fargs.arg10 = arg10;
    fargs.arg11 = arg11;
    TRANSIT_RUN_BEFORES(chain)
    if (!fargs.skip_origin) {
        transit12_func_t origin_func = (transit12_func_t)chain->hook.relo_addr;
        fargs.ret = origin_func(fargs.arg0, fargs.arg1, fargs.arg2, fargs.arg3, fargs.arg4, fargs.arg5, fargs.arg6,
                                fargs.arg7, fargs.arg8, fargs.arg9, fargs.arg10, fargs.arg11);
    }
    TRANSIT_RUN_AFTERS(chain)
    return fargs.ret;
}

void __attribute__((section(".transit12.text"))) __attribute__((__noinline__)) _transit12_end_marker(void)
{
    __asm__ volatile("");
}

/* ------------------------------------------------------------------ */
/* Hook memory: arena + origin registry                                */
/* ------------------------------------------------------------------ */

#define X86_HOOK_ARENA_SIZE (96 << 10)
#define X86_HOOK_MEM_MAX 96

/* Explicit .data placement keeps the arena inside the binary blob: the
 * injector then proves the hole fits the payload including this memory,
 * and the zero-run the blob lands in provides initialized-zero contents.
 *
 * DO NOT MOVE THIS TO .bss. Measured on the Ubuntu 7.0.0-42 host-kernel
 * (zstd --ultra -22, same injector geometry for all three cases):
 *   arena in .data + .eh_frame discarded -> blob 220136, stream 16805336 (fits)
 *   arena in .bss  + .eh_frame discarded -> blob 121832, stream 16826426 (overruns
 *      the 16807897 slot by 18529)
 * objcopy -O binary drops .bss, so the move shrinks the injected blob by 98304
 * bytes; that shrinks the injector's PT_LOAD extension by exactly 98304 and
 * hands 98304 bytes of incompressible stock kernel .text back to the
 * compressor in place of the arena's cheap zeros. The blob gets smaller and
 * the payload stream gets 20090 bytes BIGGER. */
static uint8_t x86_hook_arena[X86_HOOK_ARENA_SIZE] __attribute__((aligned(16))) __attribute__((section(".data.x86_hook")));
static uint64_t x86_hook_arena_used __attribute__((section(".data.x86_hook"))) = 0;
static int x86_hook_arena_warned __attribute__((section(".data.x86_hook"))) = 0;

struct x86_hook_reg
{
    uint64_t origin;
    int type;
    void *ptr;
};
static struct x86_hook_reg x86_hook_regs[X86_HOOK_MEM_MAX] __attribute__((section(".data.x86_hook")));
static int x86_hook_regs_num __attribute__((section(".data.x86_hook"))) = 0;

/* hook memory extents, registered for secpass (kCFI bypass) */
extern uint64_t _kp_hook_start;
extern uint64_t _kp_hook_end;

void x86_hook_mem_init(void)
{
    _kp_hook_start = (uint64_t)x86_hook_arena;
    _kp_hook_end = (uint64_t)x86_hook_arena + X86_HOOK_ARENA_SIZE;
}

enum
{
    X86_MEM_HOOK = 1,
    X86_MEM_CHAIN = 2,
    X86_MEM_FP_CHAIN = 3,
};

static void *hook_mem_zalloc(uint64_t origin, int type)
{
    size_t need = 0;
    if (type == X86_MEM_HOOK) need = sizeof(hook_t);
    else if (type == X86_MEM_CHAIN) need = sizeof(hook_chain_t);
    else need = sizeof(fp_hook_chain_t);
    need = (need + 15) & ~15ull;

    if (x86_hook_arena_used + need > X86_HOOK_ARENA_SIZE) {
        if (!x86_hook_arena_warned) {
            x86_hook_arena_warned = 1;
        }
        return 0;
    }
    if (x86_hook_regs_num >= X86_HOOK_MEM_MAX) return 0;

    void *p = &x86_hook_arena[x86_hook_arena_used];
    x86_hook_arena_used += need;
    for (uint8_t *b = p; b < (uint8_t *)p + need; b++) *b = 0;

    x86_hook_regs[x86_hook_regs_num].origin = origin;
    x86_hook_regs[x86_hook_regs_num].type = type;
    x86_hook_regs[x86_hook_regs_num].ptr = p;
    x86_hook_regs_num++;
    return p;
}

static void *hook_get_mem_from_origin(uint64_t origin)
{
    for (int i = 0; i < x86_hook_regs_num; i++) {
        if (x86_hook_regs[i].origin == origin) return x86_hook_regs[i].ptr;
    }
    return 0;
}

static void hook_mem_free(void *p)
{
    for (int i = 0; i < x86_hook_regs_num; i++) {
        if (x86_hook_regs[i].ptr == p) {
            x86_hook_regs[i].origin = 0;
            x86_hook_regs[i].ptr = 0;
            x86_hook_regs[i].type = 0;
            return;
        }
    }
}

/* ------------------------------------------------------------------ */
/* Prepare / install / uninstall                                       */
/* ------------------------------------------------------------------ */

#define X86_CALL_PATCH_SIZE 5

static hook_err_t x86_put_jmp_rel32(uint8_t *dst5, uint64_t src, uint64_t target)
{
    int64_t disp = (int64_t)target - (int64_t)(src + X86_CALL_PATCH_SIZE);
    if (disp < X86_INT32_MIN || disp > X86_INT32_MAX) return -HOOK_BAD_RELO;
    dst5[0] = 0xe9;
    *(int32_t *)(dst5 + 1) = (int32_t)disp;
    return HOOK_NO_ERR;
}

hook_err_t hook_prepare(hook_t *hook)
{
    if (is_bad_address((void *)hook->func_addr)) return -HOOK_BAD_ADDRESS;
    if (is_bad_address((void *)hook->origin_addr)) return -HOOK_BAD_ADDRESS;
    if (is_bad_address((void *)hook->replace_addr)) return -HOOK_BAD_ADDRESS;
    if (is_bad_address((void *)hook->relo_addr)) return -HOOK_BAD_RELO;

    const uint8_t *origin = (const uint8_t *)hook->origin_addr;
    int off = 0;
    int insn_count = 0;
    while (off < X86_CALL_PATCH_SIZE) {
        struct x86_insn in = x86_decode_one(origin + off);
        if (in.len <= 0) return -HOOK_BAD_RELO;
        if (off + in.len > X86_HOOK_ORIGIN_MAX) return -HOOK_BAD_RELO;
        off += in.len;
        if (++insn_count > 8) return -HOOK_BAD_RELO;
    }
    hook->tramp_insts_num = off;
    for (int i = 0; i < off; i++) hook->origin_insts[i] = origin[i];

    /* entry patch: jmp rel32 to replace_addr (only the first 5 bytes are
     * written on install; any bytes past 5 in the covered range stay
     * untouched and are restored from origin_insts on uninstall) */
    hook_err_t rc = x86_put_jmp_rel32(hook->tramp_insts, hook->origin_addr, hook->replace_addr);
    if (rc) return rc;

    /* relocate the covered instructions, then jump back */
    int cur = 0;
    int relo_off = 0;
    while (cur < off) {
        struct x86_insn in = x86_decode_one(origin + cur);
        for (int i = 0; i < in.len; i++) hook->relo_insts[relo_off + i] = origin[cur + i];
        if (in.relo == X86_RELO_REL32 || in.relo == X86_RELO_RIPREL) {
            int32_t old_disp = *(int32_t *)(hook->relo_insts + relo_off + in.relo_off);
            uint64_t insn_end_origin = hook->origin_addr + cur + in.relo_off + 4;
            uint64_t target = insn_end_origin + (int64_t)old_disp;
            uint64_t new_insn_end = hook->relo_addr + relo_off + in.relo_off + 4;
            int64_t new_disp = (int64_t)target - (int64_t)new_insn_end;
            if (new_disp < X86_INT32_MIN || new_disp > X86_INT32_MAX) return -HOOK_BAD_RELO;
            *(int32_t *)(hook->relo_insts + relo_off + in.relo_off) = (int32_t)new_disp;
        }
        relo_off += in.len;
        cur += in.len;
    }
    rc = x86_put_jmp_rel32(hook->relo_insts + relo_off, hook->relo_addr + relo_off, hook->origin_addr + off);
    if (rc) return rc;
    relo_off += X86_CALL_PATCH_SIZE;
    hook->relo_insts_num = relo_off;
    return HOOK_NO_ERR;
}
KP_EXPORT_SYMBOL(hook_prepare);

void hook_install(hook_t *hook)
{
    x86_write_text(hook->origin_addr, hook->tramp_insts, X86_CALL_PATCH_SIZE);
}
KP_EXPORT_SYMBOL(hook_install);

void hook_uninstall(hook_t *hook)
{
    x86_write_text(hook->origin_addr, hook->origin_insts, hook->tramp_insts_num);
}
KP_EXPORT_SYMBOL(hook_uninstall);

/* x86 entries never begin with a thunk jump we need to follow (IBT entries
 * are handled by the decoder); identity keeps the arm64 call sites intact. */
static inline uint64_t branch_func_addr(uint64_t addr)
{
    return addr;
}

hook_err_t hook(void *func, void *replace, void **backup)
{
    if (!func || !replace || !backup) return -HOOK_BAD_ADDRESS;
    uint64_t origin_addr = branch_func_addr((uintptr_t)func);
    hook_t *hook = (hook_t *)hook_mem_zalloc(origin_addr, X86_MEM_HOOK);
    if (!hook) return -HOOK_NO_MEM;
    hook->func_addr = (uint64_t)func;
    hook->origin_addr = origin_addr;
    hook->replace_addr = (uint64_t)replace;
    hook->relo_addr = (uint64_t)hook->relo_insts;
    *backup = (void *)hook->relo_addr;
    hook_err_t err = hook_prepare(hook);
    if (err) goto out;
    hook_install(hook);
    return HOOK_NO_ERR;
out:
    hook_mem_free(hook);
    return err;
}
KP_EXPORT_SYMBOL(hook);

void unhook(void *func)
{
    uint64_t origin = branch_func_addr((uint64_t)func);
    void *mem = hook_get_mem_from_origin(origin);
    if (!mem) return;
    hook_uninstall((hook_t *)mem);
    hook_mem_free(mem);
}
KP_EXPORT_SYMBOL(unhook);

/* ------------------------------------------------------------------ */
/* Chains                                                              */
/* ------------------------------------------------------------------ */

static hook_err_t hook_chain_prepare(uint8_t *transit, int32_t argno)
{
    uint64_t tstart, tend;
    if (argno <= 0) {
        tstart = (uint64_t)_transit0;
        tend = (uint64_t)_transit0_end_marker;
    } else if (argno <= 4) {
        tstart = (uint64_t)_transit4;
        tend = (uint64_t)_transit4_end_marker;
    } else if (argno <= 8) {
        tstart = (uint64_t)_transit8;
        tend = (uint64_t)_transit8_end_marker;
    } else {
        tstart = (uint64_t)_transit12;
        tend = (uint64_t)_transit12_end_marker;
    }
    int tlen = (int)(tend - tstart);
    if (tlen <= 0 || (size_t)tlen + 10 > TRANSIT_INST_NUM * 4) return -HOOK_TRANSIT_NO_MEM;

    hook_chain_t *chain = (hook_chain_t *)((uint8_t *)transit - offsetof(hook_chain_t, transit));
    /* movabs r10, chain ; then a verbatim copy of the template */
    transit[0] = 0x49;
    transit[1] = 0xba;
    *(uint64_t *)(transit + 2) = (uint64_t)chain;
    for (int i = 0; i < tlen; i++) transit[10 + i] = ((uint8_t *)tstart)[i];
    return HOOK_NO_ERR;
}

hook_err_t hook_chain_add(hook_chain_t *chain, void *before, void *after, void *udata)
{
    for (int i = 0; i < HOOK_CHAIN_NUM; i++) {
        if ((before && chain->befores[i] == before) || (after && chain->afters[i] == after)) return -HOOK_DUPLICATED;
        if (chain->states[i] == CHAIN_ITEM_STATE_EMPTY) {
            chain->states[i] = CHAIN_ITEM_STATE_BUSY;
            chain->udata[i] = udata;
            chain->befores[i] = before;
            chain->afters[i] = after;
            if (i + 1 > chain->chain_items_max) chain->chain_items_max = i + 1;
            chain->states[i] = CHAIN_ITEM_STATE_READY;
            return HOOK_NO_ERR;
        }
    }
    return -HOOK_CHAIN_FULL;
}
KP_EXPORT_SYMBOL(hook_chain_add);

void hook_chain_remove(hook_chain_t *chain, void *before, void *after)
{
    for (int i = 0; i < HOOK_CHAIN_NUM; i++) {
        if (chain->states[i] != CHAIN_ITEM_STATE_READY) continue;
        if ((before && chain->befores[i] == before) || (after && chain->afters[i] == after)) {
            chain->states[i] = CHAIN_ITEM_STATE_BUSY;
            chain->udata[i] = 0;
            chain->befores[i] = 0;
            chain->afters[i] = 0;
            chain->states[i] = CHAIN_ITEM_STATE_EMPTY;
            break;
        }
    }
}
KP_EXPORT_SYMBOL(hook_chain_remove);

hook_err_t hook_wrap(void *func, int32_t argno, void *before, void *after, void *udata)
{
    if (is_bad_address(func)) return -HOOK_BAD_ADDRESS;
    if (argno > 12) argno = 12;
    uint64_t faddr = (uint64_t)func;
    uint64_t origin = branch_func_addr(faddr);
    hook_chain_t *chain = (hook_chain_t *)hook_get_mem_from_origin(origin);
    if (chain) return hook_chain_add(chain, before, after, udata);

    chain = (hook_chain_t *)hook_mem_zalloc(origin, X86_MEM_CHAIN);
    if (!chain) return -HOOK_NO_MEM;
    chain->chain_items_max = 0;
    hook_t *hook = &chain->hook;
    hook->func_addr = faddr;
    hook->origin_addr = origin;
    hook->replace_addr = (uint64_t)chain->transit;
    hook->relo_addr = (uint64_t)hook->relo_insts;
    hook_err_t err = hook_prepare(hook);
    if (err) goto err;
    err = hook_chain_prepare((uint8_t *)chain->transit, argno);
    if (err) goto err;
    err = hook_chain_add(chain, before, after, udata);
    if (err) goto err;
    hook_chain_install(chain);
    return HOOK_NO_ERR;
err:
    hook_mem_free(chain);
    return err;
}
KP_EXPORT_SYMBOL(hook_wrap);

void hook_unwrap_remove(void *func, void *before, void *after, int remove)
{
    if (is_bad_address(func)) return;
    uint64_t faddr = (uint64_t)func;
    uint64_t origin = branch_func_addr(faddr);
    void *mem = hook_get_mem_from_origin(origin);
    if (!mem) return;
    hook_chain_t *chain = (hook_chain_t *)mem;
    hook_chain_remove(chain, before, after);
    if (!remove) return;
    for (int i = 0; i < HOOK_CHAIN_NUM; i++) {
        if (chain->states[i] != CHAIN_ITEM_STATE_EMPTY) return;
    }
    hook_chain_uninstall(chain);
    hook_mem_free(chain);
}
KP_EXPORT_SYMBOL(hook_unwrap_remove);

/* ------------------------------------------------------------------ */
/* Function pointer hooks (sys_call_table style)                        */
/* ------------------------------------------------------------------ */

void fp_hook(uintptr_t fp_addr, void *replace, void **backup)
{
    if (!fp_addr || !replace || !backup) return;
    void *origin = *(void **)fp_addr;
    *backup = origin;
    x86_write_text(fp_addr, &replace, sizeof(void *));
}
KP_EXPORT_SYMBOL(fp_hook);

void fp_unhook(uintptr_t fp_addr, void *backup)
{
    if (!fp_addr || !backup) return;
    x86_write_text(fp_addr, &backup, sizeof(void *));
}
KP_EXPORT_SYMBOL(fp_unhook);

/* fp transits call the original pointer stored in the chain. The same
 * _transit0/4/8/12 templates are reused: their only difference is where
 * the origin comes from, so a tiny wrapper per argno prepends a stub that
 * loads the original into the chain's hook.relo_addr slot... that would
 * race across CPUs, so instead fp hooks use dedicated templates. */

typedef uint64_t (*fp_origin0_t)(void);
typedef uint64_t (*fp_origin4_t)(uint64_t, uint64_t, uint64_t, uint64_t);
typedef uint64_t (*fp_origin8_t)(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t);
typedef uint64_t (*fp_origin12_t)(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t,
                                  uint64_t, uint64_t, uint64_t, uint64_t);

#define FP_TRANSIT_DISPATCH_BEGIN(chain_var)                      \
    fp_hook_chain_t *chain_var = current_inline_hook_chain_fp();  \
    if (!chain_var) return 0;                                    \
    hook_fargs12_t fargs;                                        \
    fargs.chain = chain_var;                                     \
    fargs.skip_origin = 0;                                       \
    fargs.local.data0 = 0;                                       \
    fargs.local.data1 = 0;                                       \
    fargs.local.data2 = 0;                                       \
    fargs.local.data3 = 0;                                       \
    fargs.local.data4 = 0;                                       \
    fargs.local.data5 = 0;                                       \
    fargs.local.data6 = 0;                                       \
    fargs.local.data7 = 0;                                       \
    fargs.ret = 0;

static inline fp_hook_chain_t *current_inline_hook_chain_fp(void)
{
    fp_hook_chain_t *chain;
    __asm__ volatile("movq %%r10, %0" : "=r"(chain) : : "memory");
    return chain;
}

uint64_t __attribute__((section(".fp_transit.text"))) __attribute__((__noinline__)) _fp_transit4(uint64_t arg0,
                                                                                                 uint64_t arg1,
                                                                                                 uint64_t arg2,
                                                                                                 uint64_t arg3)
{
    FP_TRANSIT_DISPATCH_BEGIN(chain)
    fargs.arg0 = arg0;
    fargs.arg1 = arg1;
    fargs.arg2 = arg2;
    fargs.arg3 = arg3;
    TRANSIT_RUN_BEFORES(chain)
    if (!fargs.skip_origin) {
        fp_origin4_t origin_func = (fp_origin4_t)chain->hook.origin_fp;
        fargs.ret = origin_func(fargs.arg0, fargs.arg1, fargs.arg2, fargs.arg3);
    }
    TRANSIT_RUN_AFTERS(chain)
    return fargs.ret;
}

void __attribute__((section(".fp_transit.text"))) __attribute__((__noinline__)) _fp_transit4_end_marker(void)
{
    __asm__ volatile("");
}

uint64_t __attribute__((section(".fp_transit.text"))) __attribute__((__noinline__))
_fp_transit8(uint64_t arg0, uint64_t arg1, uint64_t arg2, uint64_t arg3, uint64_t arg4, uint64_t arg5, uint64_t arg6,
            uint64_t arg7)
{
    FP_TRANSIT_DISPATCH_BEGIN(chain)
    fargs.arg0 = arg0;
    fargs.arg1 = arg1;
    fargs.arg2 = arg2;
    fargs.arg3 = arg3;
    fargs.arg4 = arg4;
    fargs.arg5 = arg5;
    fargs.arg6 = arg6;
    fargs.arg7 = arg7;
    TRANSIT_RUN_BEFORES(chain)
    if (!fargs.skip_origin) {
        fp_origin8_t origin_func = (fp_origin8_t)chain->hook.origin_fp;
        fargs.ret =
            origin_func(fargs.arg0, fargs.arg1, fargs.arg2, fargs.arg3, fargs.arg4, fargs.arg5, fargs.arg6, fargs.arg7);
    }
    TRANSIT_RUN_AFTERS(chain)
    return fargs.ret;
}

void __attribute__((section(".fp_transit.text"))) __attribute__((__noinline__)) _fp_transit8_end_marker(void)
{
    __asm__ volatile("");
}

uint64_t __attribute__((section(".fp_transit.text"))) __attribute__((__noinline__)) _fp_transit12(
    uint64_t arg0, uint64_t arg1, uint64_t arg2, uint64_t arg3, uint64_t arg4, uint64_t arg5, uint64_t arg6,
    uint64_t arg7, uint64_t arg8, uint64_t arg9, uint64_t arg10, uint64_t arg11)
{
    FP_TRANSIT_DISPATCH_BEGIN(chain)
    fargs.arg0 = arg0;
    fargs.arg1 = arg1;
    fargs.arg2 = arg2;
    fargs.arg3 = arg3;
    fargs.arg4 = arg4;
    fargs.arg5 = arg5;
    fargs.arg6 = arg6;
    fargs.arg7 = arg7;
    fargs.arg8 = arg8;
    fargs.arg9 = arg9;
    fargs.arg10 = arg10;
    fargs.arg11 = arg11;
    TRANSIT_RUN_BEFORES(chain)
    if (!fargs.skip_origin) {
        fp_origin12_t origin_func = (fp_origin12_t)chain->hook.origin_fp;
        fargs.ret = origin_func(fargs.arg0, fargs.arg1, fargs.arg2, fargs.arg3, fargs.arg4, fargs.arg5, fargs.arg6,
                                fargs.arg7, fargs.arg8, fargs.arg9, fargs.arg10, fargs.arg11);
    }
    TRANSIT_RUN_AFTERS(chain)
    return fargs.ret;
}

void __attribute__((section(".fp_transit.text"))) __attribute__((__noinline__)) _fp_transit12_end_marker(void)
{
    __asm__ volatile("");
}

uint64_t __attribute__((section(".fp_transit.text"))) __attribute__((__noinline__)) _fp_transit0(void)
{
    FP_TRANSIT_DISPATCH_BEGIN(chain)
    TRANSIT_RUN_BEFORES(chain)
    if (!fargs.skip_origin) {
        fp_origin0_t origin_func = (fp_origin0_t)chain->hook.origin_fp;
        fargs.ret = origin_func();
    }
    TRANSIT_RUN_AFTERS(chain)
    return fargs.ret;
}

void __attribute__((section(".fp_transit.text"))) __attribute__((__noinline__)) _fp_transit0_end_marker(void)
{
    __asm__ volatile("");
}

static hook_err_t fp_chain_prepare(uint8_t *transit, int32_t argno)
{
    uint64_t tstart, tend;
    if (argno <= 0) {
        tstart = (uint64_t)_fp_transit0;
        tend = (uint64_t)_fp_transit0_end_marker;
    } else if (argno <= 4) {
        tstart = (uint64_t)_fp_transit4;
        tend = (uint64_t)_fp_transit4_end_marker;
    } else if (argno <= 8) {
        tstart = (uint64_t)_fp_transit8;
        tend = (uint64_t)_fp_transit8_end_marker;
    } else {
        tstart = (uint64_t)_fp_transit12;
        tend = (uint64_t)_fp_transit12_end_marker;
    }
    int tlen = (int)(tend - tstart);
    if (tlen <= 0 || (size_t)tlen + 10 > TRANSIT_INST_NUM * 4) return -HOOK_TRANSIT_NO_MEM;

    fp_hook_chain_t *chain = (fp_hook_chain_t *)((uint8_t *)transit - offsetof(fp_hook_chain_t, transit));
    transit[0] = 0x49;
    transit[1] = 0xba;
    *(uint64_t *)(transit + 2) = (uint64_t)chain;
    for (int i = 0; i < tlen; i++) transit[10 + i] = ((uint8_t *)tstart)[i];
    return HOOK_NO_ERR;
}

/* fp chains embed fp_hook_t, whose layout differs from hook_t, so they get
 * their own add/remove operating on the correct field offsets. */
static hook_err_t fp_chain_add(fp_hook_chain_t *chain, void *before, void *after, void *udata)
{
    for (int i = 0; i < FP_HOOK_CHAIN_NUM; i++) {
        if ((before && chain->befores[i] == before) || (after && chain->afters[i] == after)) return -HOOK_DUPLICATED;
        if (chain->states[i] == CHAIN_ITEM_STATE_EMPTY) {
            chain->states[i] = CHAIN_ITEM_STATE_BUSY;
            chain->udata[i] = udata;
            chain->befores[i] = before;
            chain->afters[i] = after;
            if (i + 1 > chain->chain_items_max) chain->chain_items_max = i + 1;
            chain->states[i] = CHAIN_ITEM_STATE_READY;
            return HOOK_NO_ERR;
        }
    }
    return -HOOK_CHAIN_FULL;
}

static void fp_chain_remove(fp_hook_chain_t *chain, void *before, void *after)
{
    for (int i = 0; i < FP_HOOK_CHAIN_NUM; i++) {
        if (chain->states[i] != CHAIN_ITEM_STATE_READY) continue;
        if ((before && chain->befores[i] == before) || (after && chain->afters[i] == after)) {
            chain->states[i] = CHAIN_ITEM_STATE_BUSY;
            chain->udata[i] = 0;
            chain->befores[i] = 0;
            chain->afters[i] = 0;
            chain->states[i] = CHAIN_ITEM_STATE_EMPTY;
            break;
        }
    }
}

hook_err_t fp_hook_wrap(uintptr_t fp_addr, int32_t argno, void *before, void *after, void *udata)
{
    if (argno > 12) argno = 12;
    if (argno < 1) argno = 1; /* syscall wrappers: single pt_regs* argument */
    fp_hook_chain_t *chain = (fp_hook_chain_t *)hook_get_mem_from_origin(fp_addr);
    if (chain) return fp_chain_add(chain, before, after, udata);

    chain = (fp_hook_chain_t *)hook_mem_zalloc(fp_addr, X86_MEM_FP_CHAIN);
    if (!chain) return -HOOK_NO_MEM;
    chain->chain_items_max = 0;
    chain->hook.fp_addr = fp_addr;
    chain->hook.origin_fp = *(uint64_t *)fp_addr;
    chain->hook.replace_addr = (uint64_t)chain->transit;

    hook_err_t err = fp_chain_prepare((uint8_t *)chain->transit, argno);
    if (err) goto err;
    err = fp_chain_add(chain, before, after, udata);
    if (err) goto err;
    x86_write_text(fp_addr, &chain->hook.replace_addr, sizeof(void *));
    return HOOK_NO_ERR;
err:
    hook_mem_free(chain);
    return err;
}
KP_EXPORT_SYMBOL(fp_hook_wrap);

void fp_hook_unwrap(uintptr_t fp_addr, void *before, void *after)
{
    void *mem = hook_get_mem_from_origin(fp_addr);
    if (!mem) return;
    fp_hook_chain_t *chain = (fp_hook_chain_t *)mem;
    fp_chain_remove(chain, before, after);
    for (int i = 0; i < FP_HOOK_CHAIN_NUM; i++) {
        if (chain->states[i] != CHAIN_ITEM_STATE_EMPTY) return;
    }
    x86_write_text(fp_addr, &chain->hook.origin_fp, sizeof(void *));
    hook_mem_free(chain);
}
KP_EXPORT_SYMBOL(fp_hook_unwrap);
