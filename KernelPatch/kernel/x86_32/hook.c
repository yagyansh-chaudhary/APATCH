/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * x86_32 inline hook engine for the KernelPatch payload.
 * Mirrors x86/hook.c but for 32-bit.
 */

#include <hook.h>
#include <log.h>
#include <symbol.h>
#include <stdint.h>
#include <stddef.h>

/* Private memcpy/memset for early boot */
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

/* ------------------------------------------------------------------ */
/* Text write-protection bypass                                       */
/* ------------------------------------------------------------------ */

static inline uint32_t x86_read_cr0(void)
{
    uint32_t val;
    __asm__ volatile("movl %%cr0, %0" : "=r"(val));
    return val;
}

static inline void x86_write_cr0(uint32_t val)
{
    __asm__ volatile("movl %0, %%cr0" : : "r"(val) : "memory");
}

static inline void x86_text_sync(void)
{
    unsigned int a, b, c, d;
    __asm__ volatile("cpuid" : "=a"(a), "=b"(b), "=c"(c), "=d"(d) : : "memory");
}

void x86_write_text(uint32_t addr, const void *bytes, int len)
{
    uint32_t cr0 = x86_read_cr0();
    if (cr0 & 0x10000u) {
        x86_write_cr0(cr0 & ~0x10000u);
        memcpy((void *)(uintptr_t)addr, bytes, len);
        x86_text_sync();
        x86_write_cr0(cr0);
    } else {
        memcpy((void *)(uintptr_t)addr, bytes, len);
        x86_text_sync();
    }
}

/* ------------------------------------------------------------------ */
/* Hook memory management (same pattern as x86_64)                    */
/* ------------------------------------------------------------------ */

#define X86_32_HOOK_ARENA_SIZE (256 << 10)
#define X86_32_HOOK_MEM_MAX 64

uint8_t x86_32_hook_arena[X86_32_HOOK_ARENA_SIZE] __attribute__((aligned(16)));
KP_EXPORT_SYMBOL(x86_32_hook_arena);
static size_t x86_32_hook_arena_used = 0;
static int x86_32_hook_arena_warned = 0;

struct hook_reg
{
    uint32_t origin;
    int type;
    void *ptr;
};

static struct hook_reg x86_32_hook_regs[X86_32_HOOK_MEM_MAX];
static int x86_32_hook_regs_num = 0;

enum
{
    X86_32_MEM_HOOK = 1,
    X86_32_MEM_CHAIN = 2,
    X86_32_MEM_FP_CHAIN = 3,
};

static void *hook_mem_zalloc(uint32_t origin, int type)
{
    size_t need = 0;
    if (type == X86_32_MEM_HOOK) need = sizeof(hook_t);
    else if (type == X86_32_MEM_CHAIN) need = sizeof(hook_chain_t);
    else need = sizeof(fp_hook_chain_t);
    need = (need + 15) & ~15u;

    if (x86_32_hook_arena_used + need > X86_32_HOOK_ARENA_SIZE) {
        if (!x86_32_hook_arena_warned) {
            x86_32_hook_arena_warned = 1;
        }
        return 0;
    }
    if (x86_32_hook_regs_num >= X86_32_HOOK_MEM_MAX) return 0;

    void *p = &x86_32_hook_arena[x86_32_hook_arena_used];
    x86_32_hook_arena_used += need;
    for (uint8_t *b = p; b < (uint8_t *)p + need; b++) *b = 0;

    x86_32_hook_regs[x86_32_hook_regs_num].origin = origin;
    x86_32_hook_regs[x86_32_hook_regs_num].type = type;
    x86_32_hook_regs[x86_32_hook_regs_num].ptr = p;
    x86_32_hook_regs_num++;
    return p;
}

static void *hook_get_mem_from_origin(uint32_t origin)
{
    for (int i = 0; i < x86_32_hook_regs_num; i++) {
        if (x86_32_hook_regs[i].origin == origin) return x86_32_hook_regs[i].ptr;
    }
    return 0;
}

static void hook_mem_free(void *p)
{
    for (int i = 0; i < x86_32_hook_regs_num; i++) {
        if (x86_32_hook_regs[i].ptr == p) {
            x86_32_hook_regs[i].origin = 0;
            x86_32_hook_regs[i].ptr = 0;
            x86_32_hook_regs[i].type = 0;
            return;
        }
    }
}

/* ------------------------------------------------------------------ */
/* Minimal x86_32 instruction decoder                                 */
/* ------------------------------------------------------------------ */

enum x86_relo_kind
{
    X86_RELO_NONE = 0,
    X86_RELO_REL32,  /* E8/E9: target must stay absolute after the copy */
    X86_RELO_RIPREL, /* Not in 32-bit */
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
        case 0x66: case 0x67: case 0x2e: case 0x3e:
        case 0x26: case 0x36: case 0x64: case 0x65:
        case 0xf0: case 0xf2: case 0xf3:
            return 1;
        default:
            return 0;
    }
}

static int x86_modrm_disp(uint8_t modrm, uint8_t *next_has_sib)
{
    uint8_t mod = modrm >> 6;
    uint8_t rm = modrm & 7;
    *next_has_sib = 0;

    if (mod == 3) return 0;
    if (mod == 0 && rm == 5) return 4; /* disp32 with no base */
    if (rm == 4) {
        *next_has_sib = 1;
        return 0;
    }
    if (mod == 1) return 1;
    if (mod == 2) return 4;
    return 0;
}

static int x86_sib_disp(uint8_t modrm, uint8_t sib)
{
    uint8_t mod = modrm >> 6;
    uint8_t base = sib & 7;
    if (mod == 0 && base == 5) return 4; /* disp32 */
    return 0;
}

/* Returns instruction length, or <0 if not understood. */
static int x86_decode_insn(const uint8_t *p, struct x86_insn *insn)
{
    int len = 0;
    uint8_t op;

    /* Legacy prefixes */
    while (x86_is_legacy_prefix(p[len])) len++;

    op = p[len];
    len++;

    /* 0xe8 CALL rel32, 0xe9 JMP rel32 */
    if (op == 0xe8 || op == 0xe9) {
        insn->len = len + 4;
        insn->relo = X86_RELO_REL32;
        insn->relo_off = len;
        return insn->len;
    }

    /* 0x0f two-byte opcodes */
    if (op == 0x0f) {
        op = p[len];
        len++;
        /* 0x80-0x8f Jcc rel32 */
        if (op >= 0x80 && op <= 0x8f) {
            insn->len = len + 4;
            insn->relo = X86_RELO_REL32;
            insn->relo_off = len;
            return insn->len;
        }
        return -1;
    }

    /* ModRM-required opcodes */
    if ((op & 0xc4) == 0x00 || (op & 0xc4) == 0x80 ||
        (op & 0xc7) == 0x04 || (op & 0xc7) == 0x84 ||
        (op & 0xc7) == 0x05 || (op & 0xc7) == 0x85 ||
        (op & 0xc7) == 0x06 || (op & 0xc7) == 0x86 ||
        (op & 0xc7) == 0x07 || (op & 0xc7) == 0x87 ||
        (op & 0xfc) == 0xc0 || (op & 0xfe) == 0xd0 ||
        (op & 0xfe) == 0xf6 || (op & 0xfe) == 0xfe) {
        if (len >= 15) return -1;
        uint8_t modrm = p[len++];
        uint8_t has_sib = 0;
        int disp = x86_modrm_disp(modrm, &has_sib);
        if (has_sib) {
            if (len >= 15) return -1;
            uint8_t sib = p[len++];
            disp = x86_sib_disp(modrm, sib);
        }
        insn->len = len + disp;
        if (insn->len > 15) return -1;
        if (disp == 4 && ((modrm >> 6) == 0) && (modrm & 7) == 5) {
            insn->relo = X86_RELO_REL32;
            insn->relo_off = len;
        }
        return insn->len;
    }

    /* Simple opcodes */
    if (op == 0xeb) { /* JMP rel8 */
        insn->len = len + 1;
        return insn->len;
    }
    if ((op & 0xf0) == 0x70) { /* Jcc rel8 */
        insn->len = len + 1;
        return insn->len;
    }
    if ((op & 0xf8) == 0xb8) { /* MOV r32, imm32 */
        insn->len = len + 4;
        return insn->len;
    }

    /* Default: no relocation needed */
    insn->len = len;
    insn->relo = X86_RELO_NONE;
    return len;
}

/* ------------------------------------------------------------------ */
/* Hook engine (using hook_t like x86_64, matching header)            */
/* ------------------------------------------------------------------ */

#define MAX_RELOC_INSNS 16

struct hook_reloc
{
    uint32_t target;
    int relo_off;
};

static hook_err_t x86_32_relocate_insns(const uint8_t *src, uint8_t *dst, int max_len,
                                         struct hook_reloc *relocs, int *nrelocs)
{
    int copied = 0;
    *nrelocs = 0;

    while (copied < max_len) {
        struct x86_insn insn;
        int len = x86_decode_insn(src + copied, &insn);
        if (len <= 0) return -HOOK_BAD_RELO;

        memcpy(dst + copied, src + copied, len);

        if (insn.relo != X86_RELO_NONE) {
            if (*nrelocs >= MAX_RELOC_INSNS) return -HOOK_BAD_RELO;
            int32_t disp = *(int32_t *)(src + copied + insn.relo_off);
            uint32_t target = (uint32_t)((uintptr_t)(src + copied + len) + disp);
            relocs[*nrelocs].target = target;
            relocs[*nrelocs].relo_off = copied + insn.relo_off;
            (*nrelocs)++;
        }

        copied += len;
        if (copied >= 5) break;
    }

    return HOOK_NO_ERR;
}

static void x86_32_apply_relocs(uint8_t *buf, struct hook_reloc *relocs, int nrelocs,
                                 uint32_t new_base)
{
    for (int i = 0; i < nrelocs; i++) {
        int32_t new_disp = (int32_t)relocs[i].target - (int32_t)(new_base + relocs[i].relo_off + 4);
        *(int32_t *)(buf + relocs[i].relo_off) = new_disp;
    }
}

static hook_err_t x86_32_put_jmp_rel32(uint8_t *dst5, uint32_t src, uint32_t target)
{
    int32_t disp = (int32_t)target - (int32_t)(src + 5);
    /* disp is int32_t so comparison is always valid; just check if target fits in rel32 */
    if ((uint32_t)(target - src - 5) > 0x7FFFFFFF && (int32_t)(target - src - 5) < -0x80000000) return -HOOK_BAD_RELO;
    dst5[0] = 0xe9;
    *(int32_t *)(dst5 + 1) = disp;
    return HOOK_NO_ERR;
}

hook_err_t hook_prepare(hook_t *hook)
{
    if (is_bad_address((void *)hook->func_addr)) return -HOOK_BAD_ADDRESS;
    if (is_bad_address((void *)hook->origin_addr)) return -HOOK_BAD_ADDRESS;
    if (is_bad_address((void *)hook->replace_addr)) return -HOOK_BAD_ADDRESS;
    if (is_bad_address((void *)hook->relo_addr)) return -HOOK_BAD_RELO;

    const uint8_t *origin = (const uint8_t *)hook->origin_addr;

    /* Copy original bytes (at least 5 for JMP rel32) */
    int tramp_len = 0;
    struct hook_reloc relocs[MAX_RELOC_INSNS];
    int nrelocs = 0;
    hook_err_t err = x86_32_relocate_insns(origin, (uint8_t *)hook->tramp_insts, TRAMPOLINE_MAX_NUM * 4, relocs, &nrelocs);
    if (err) return err;
    
    tramp_len = 0;
    while (tramp_len < 5) {
        struct x86_insn insn;
        int len = x86_decode_insn(origin + tramp_len, &insn);
        if (len <= 0) return -HOOK_BAD_RELO;
        tramp_len += len;
    }
    hook->tramp_insts_num = tramp_len;
    
    /* Copy original instructions to origin_insts for uninstall */
    for (int i = 0; i < tramp_len; i++) {
        hook->origin_insts[i] = origin[i];
    }

    /* Add jump back to target + tramp_len */
    uint32_t jmp_back_target = (uint32_t)(uintptr_t)(origin + tramp_len);
    uint32_t jmp_back_from = (uint32_t)(uintptr_t)(hook->tramp_insts + tramp_len);
    int32_t disp = (int32_t)jmp_back_target - (int32_t)(jmp_back_from + 5);
    hook->tramp_insts[tramp_len] = 0xe9; /* JMP rel32 */
    *(int32_t *)(hook->tramp_insts + tramp_len + 1) = disp;
    hook->relo_insts_num = tramp_len + 5;

    /* Apply relocations for trampoline's new location */
    x86_32_apply_relocs((uint8_t *)hook->tramp_insts, relocs, nrelocs, (uint32_t)(uintptr_t)hook->tramp_insts);

    return HOOK_NO_ERR;
}

void hook_install(hook_t *hook)
{
    uint8_t patch[5];
    x86_32_put_jmp_rel32(patch, (uint32_t)hook->origin_addr, (uint32_t)hook->replace_addr);
    x86_write_text((uint32_t)hook->origin_addr, patch, 5);
}

void hook_uninstall(hook_t *hook)
{
    x86_write_text((uint32_t)hook->origin_addr, hook->origin_insts, hook->tramp_insts_num);
}
KP_EXPORT_SYMBOL(hook_uninstall);

static inline uint32_t branch_func_addr(uint32_t addr)
{
    return addr;
}

hook_err_t hook(void *func, void *replace, void **backup)
{
    if (!func || !replace || !backup) return -HOOK_BAD_ADDRESS;
    uint32_t origin_addr = branch_func_addr((uintptr_t)func);
    hook_t *hook = (hook_t *)hook_mem_zalloc(origin_addr, X86_32_MEM_HOOK);
    if (!hook) return -HOOK_NO_MEM;
    hook->func_addr = (uint32_t)func;
    hook->origin_addr = origin_addr;
    hook->replace_addr = (uint32_t)replace;
    hook->relo_addr = (uint32_t)hook->relo_insts;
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
    uint32_t origin = branch_func_addr((uint32_t)func);
    void *mem = hook_get_mem_from_origin(origin);
    if (!mem) return;
    hook_uninstall((hook_t *)mem);
    hook_mem_free(mem);
}
KP_EXPORT_SYMBOL(unhook);

/* ------------------------------------------------------------------ */
/* Chains (stub - not fully implemented yet)                          */
/* ------------------------------------------------------------------ */

hook_err_t hook_chain_add(hook_chain_t *chain, void *before, void *after, void *udata)
{
    (void)chain; (void)before; (void)after; (void)udata;
    return -HOOK_CHAIN_FULL;
}
KP_EXPORT_SYMBOL(hook_chain_add);

void hook_chain_remove(hook_chain_t *chain, void *before, void *after)
{
    (void)chain; (void)before; (void)after;
}
KP_EXPORT_SYMBOL(hook_chain_remove);

void *hook_mem_alloc(size_t size)
{
    (void)size;
    return hook_mem_zalloc(0, X86_32_MEM_CHAIN);
}
KP_EXPORT_SYMBOL(hook_mem_alloc);

void hook_mem_free_wrapper(void *p)
{
    hook_mem_free(p);
}
KP_EXPORT_SYMBOL(hook_mem_free_wrapper);

void *fp_hook_chain_create(uintptr_t fp_addr, int max_items)
{
    (void)fp_addr; (void)max_items;
    return 0;
}
KP_EXPORT_SYMBOL(fp_hook_chain_create);

void fp_hook_chain_destroy(void *chain)
{
    (void)chain;
}
KP_EXPORT_SYMBOL(fp_hook_chain_destroy);

hook_err_t fp_hook_chain_add(void *chain, void *before, void *after, void *udata)
{
    (void)chain; (void)before; (void)after; (void)udata;
    return -HOOK_CHAIN_FULL;
}
KP_EXPORT_SYMBOL(fp_hook_chain_add);

hook_err_t fp_hook_chain_remove(void *chain, void *before, void *after)
{
    (void)chain; (void)before; (void)after;
    return HOOK_NO_ERR;
}
KP_EXPORT_SYMBOL(fp_hook_chain_remove);

void *fp_hook_mem_alloc(size_t size)
{
    (void)size;
    return hook_mem_zalloc(0, X86_32_MEM_FP_CHAIN);
}
KP_EXPORT_SYMBOL(fp_hook_mem_alloc);

void fp_hook_mem_free(void *p)
{
    hook_mem_free(p);
}
KP_EXPORT_SYMBOL(fp_hook_mem_free);

int x86_32_hook_mem_init(void)
{
    /* Reset arena */
    x86_32_hook_arena_used = 0;
    x86_32_hook_arena_warned = 0;
    x86_32_hook_regs_num = 0;
    return 0;
}
KP_EXPORT_SYMBOL(x86_32_hook_mem_init);

/* ------------------------------------------------------------------ */
/* 32-bit transit templates                                            */
/* ------------------------------------------------------------------ */

static inline hook_chain_t *current_inline_hook_chain(void)
{
    hook_chain_t *chain;
    __asm__ volatile("movl %%eax, %0" : "=r"(chain) : : "memory");
    return chain;
}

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

typedef uint32_t (*transit0_func_t)(void);
typedef uint32_t (*transit4_func_t)(uint32_t, uint32_t, uint32_t, uint32_t);
typedef uint32_t (*transit8_func_t)(uint32_t, uint32_t, uint32_t, uint32_t, uint32_t, uint32_t, uint32_t, uint32_t);
typedef uint32_t (*transit12_func_t)(uint32_t, uint32_t, uint32_t, uint32_t, uint32_t, uint32_t, uint32_t, uint32_t,
                                      uint32_t, uint32_t, uint32_t, uint32_t);

uint32_t __attribute__((section(".transit0.text"))) __attribute__((__noinline__)) _transit0(void)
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

uint32_t __attribute__((section(".transit4.text"))) __attribute__((__noinline__))
_transit4(uint32_t arg0, uint32_t arg1, uint32_t arg2, uint32_t arg3)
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

uint32_t __attribute__((section(".transit8.text"))) __attribute__((__noinline__))
_transit8(uint32_t arg0, uint32_t arg1, uint32_t arg2, uint32_t arg3, uint32_t arg4, uint32_t arg5, uint32_t arg6,
          uint32_t arg7)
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

uint32_t __attribute__((section(".transit12.text"))) __attribute__((__noinline__)) _transit12(
    uint32_t arg0, uint32_t arg1, uint32_t arg2, uint32_t arg3, uint32_t arg4, uint32_t arg5, uint32_t arg6,
    uint32_t arg7, uint32_t arg8, uint32_t arg9, uint32_t arg10, uint32_t arg11)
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
/* Chain preparation / install                                         */
/* ------------------------------------------------------------------ */

static hook_err_t hook_chain_prepare(uint8_t *transit, int32_t argno)
{
    uint32_t tstart, tend;
    if (argno <= 0) {
        tstart = (uint32_t)_transit0;
        tend = (uint32_t)_transit0_end_marker;
    } else if (argno <= 4) {
        tstart = (uint32_t)_transit4;
        tend = (uint32_t)_transit4_end_marker;
    } else if (argno <= 8) {
        tstart = (uint32_t)_transit8;
        tend = (uint32_t)_transit8_end_marker;
    } else {
        tstart = (uint32_t)_transit12;
        tend = (uint32_t)_transit12_end_marker;
    }
    int tlen = (int)(tend - tstart);
    if (tlen <= 0 || tlen > TRANSIT_INST_NUM * 4 - 16) return -HOOK_TRANSIT_NO_MEM;

    hook_chain_t *chain = (hook_chain_t *)((uint8_t *)transit - offsetof(hook_chain_t, transit));
    /* mov eax, chain ; then a verbatim copy of the template */
    transit[0] = 0xb8; /* mov eax, imm32 */
    *(uint32_t *)(transit + 1) = (uint32_t)chain;
    for (int i = 0; i < tlen; i++) transit[5 + i] = ((uint8_t *)tstart)[i];
    return HOOK_NO_ERR;
}


/* ------------------------------------------------------------------ */
/* Symbols for region/extra/hook/rox/rw boundaries                      */
/* These are initialized by x86_32_runtime_start()                    */
/* ------------------------------------------------------------------ */

uint32_t _kp_hook_start = 0;
KP_EXPORT_SYMBOL(_kp_hook_start);

uint32_t _kp_hook_end = 0;
KP_EXPORT_SYMBOL(_kp_hook_end);

uint32_t _kp_extra_start = 0;
KP_EXPORT_SYMBOL(_kp_extra_start);

uint32_t _kp_extra_end = 0;
KP_EXPORT_SYMBOL(_kp_extra_end);

uint32_t _kp_rox_start = 0;
KP_EXPORT_SYMBOL(_kp_rox_start);

uint32_t _kp_rox_end = 0;
KP_EXPORT_SYMBOL(_kp_rox_end);

uint32_t _kp_rw_start = 0;
KP_EXPORT_SYMBOL(_kp_rw_start);

uint32_t _kp_rw_end = 0;
KP_EXPORT_SYMBOL(_kp_rw_end);

uint32_t _kp_region_start = 0;
KP_EXPORT_SYMBOL(_kp_region_start);

uint32_t _kp_region_end = 0;
KP_EXPORT_SYMBOL(_kp_region_end);

/* Chain install/uninstall are defined as static inline in hook.h */
/* They call hook_install/hook_uninstall which we implement */

hook_err_t hook_wrap(void *func, int32_t argno, void *before, void *after, void *udata)
{
    if (is_bad_address(func)) return -HOOK_BAD_ADDRESS;
    if (argno > 12) argno = 12;
    uint32_t faddr = (uint32_t)func;
    uint32_t origin = branch_func_addr(faddr);
    hook_chain_t *chain = (hook_chain_t *)hook_get_mem_from_origin(origin);
    if (chain) return hook_chain_add(chain, before, after, udata);

    chain = (hook_chain_t *)hook_mem_zalloc(origin, X86_32_MEM_CHAIN);
    if (!chain) return -HOOK_NO_MEM;
    chain->chain_items_max = 0;
    hook_t *hook = &chain->hook;
    hook->func_addr = faddr;
    hook->origin_addr = origin;
    hook->replace_addr = (uint32_t)chain->transit;
    hook->relo_addr = (uint32_t)hook->relo_insts;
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
