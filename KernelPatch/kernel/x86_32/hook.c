/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * i386 inline and function-pointer hook engine.
 *
 * The entry patch and the trampoline return are five-byte near jumps.  The
 * instruction decoder is deliberately a whitelist: an unknown instruction is
 * rejected instead of being copied with a guessed length or displacement.
 *
 * Copied C transit functions are not position independent on i386.  Instead,
 * hook_chain_prepare() emits a small byte-code stub which preserves the
 * callee-saved registers, copies the declared stack arguments, and calls a C
 * dispatcher with (chain, argv, argc).  Both dispatcher entry points are
 * explicitly regparm(0), so the stack-passing contract does not depend on the
 * payload's global compiler options.  No register is reserved for the chain.
 *
 * SMP LIMITATION: x86_write_text() uses CR0.WP and a serializing instruction;
 * it is not an int3/stop_machine text-poke protocol.  The five-byte entry write
 * is not atomic with respect to another CPU executing the target.  Hooks and
 * hotpatches must therefore be installed before SMP bring-up or while all other
 * CPUs and the target code are quiesced.  Chain removal has the same lifetime
 * restriction as the arm64/x86_64 implementations.
 */

#include <hook.h>
#include <log.h>
#include <symbol.h>
#include <stdint.h>
#include <stddef.h>

/* The hook engine can run before the kernel string kfuncs are resolved. */
static void *x86_memcpy(void *dst, const void *src, size_t n)
{
    uint8_t *d = dst;
    const uint8_t *s = src;
    while (n--) *d++ = *s++;
    return dst;
}

static void *x86_memset(void *dst, uint8_t value, size_t n)
{
    uint8_t *d = dst;
    while (n--) *d++ = value;
    return dst;
}

#define memcpy x86_memcpy
#define memset x86_memset

static uint32_t x86_32_load32(const void *ptr)
{
    const uint8_t *p = ptr;
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static void x86_32_store32(void *ptr, uint32_t value)
{
    uint8_t *p = ptr;
    p[0] = (uint8_t)value;
    p[1] = (uint8_t)(value >> 8);
    p[2] = (uint8_t)(value >> 16);
    p[3] = (uint8_t)(value >> 24);
}

/* ------------------------------------------------------------------ */
/* Text write-protection bypass                                        */
/* ------------------------------------------------------------------ */

static inline uint32_t x86_read_cr0(void)
{
    uint32_t value;
    __asm__ volatile("movl %%cr0, %0" : "=r"(value));
    return value;
}

static inline void x86_write_cr0(uint32_t value)
{
    __asm__ volatile("movl %0, %%cr0" : : "r"(value) : "memory");
}

static inline void x86_text_sync(void)
{
    unsigned int a, b, c, d;
    __asm__ volatile("cpuid" : "=a"(a), "=b"(b), "=c"(c), "=d"(d) : "0"(0) : "memory");
}

void x86_write_text(uint32_t addr, const void *bytes, int len)
{
    if (!bytes || len <= 0) return;

    uint32_t cr0 = x86_read_cr0();
    if (cr0 & 0x10000u) {
        x86_write_cr0(cr0 & ~0x10000u);
        memcpy((void *)(uintptr_t)addr, bytes, (size_t)len);
        x86_text_sync();
        x86_write_cr0(cr0);
    } else {
        memcpy((void *)(uintptr_t)addr, bytes, (size_t)len);
        x86_text_sync();
    }
}

/* ------------------------------------------------------------------ */
/* Conservative i386 instruction decoder                               */
/* ------------------------------------------------------------------ */

#define X86_32_INSN_MAX 15

enum x86_32_relo_kind
{
    X86_32_RELO_NONE = 0,
    X86_32_RELO_REL32,
};

struct x86_32_insn
{
    int len;
    enum x86_32_relo_kind relo;
    int relo_off;
};

static int x86_32_is_legacy_prefix(uint8_t op)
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

/* Return the byte immediately after the ModRM/SIB/displacement portion, or -1.
 * In 32-bit addressing mod=00,r/m=101 and SIB mod=00,base=101 are absolute
 * disp32 addresses.  They are not EIP-relative and must never be relocated. */
static int x86_32_after_modrm(const uint8_t *code, int pos)
{
    if (pos < 0 || pos >= X86_32_INSN_MAX) return -1;
    uint8_t modrm = code[pos++];
    unsigned int mod = modrm >> 6;
    unsigned int rm = modrm & 7;
    int disp = 0;

    if (mod == 3) return pos;

    if (rm == 4) {
        if (pos >= X86_32_INSN_MAX) return -1;
        uint8_t sib = code[pos++];
        unsigned int base = sib & 7;
        if (mod == 0 && base == 5) disp = 4;
    } else if (mod == 0 && rm == 5) {
        disp = 4;
    }

    if (mod == 1) disp = 1;
    else if (mod == 2) disp = 4;

    if (pos + disp > X86_32_INSN_MAX) return -1;
    return pos + disp;
}

static struct x86_32_insn x86_32_decode_one(const uint8_t *code)
{
    struct x86_32_insn in = { -1, X86_32_RELO_NONE, -1 };
    int pos = 0;
    int operand_16 = 0;

    /* ENDBR32 is the only 0f 1e form accepted here. */
    if (code[0] == 0xf3 && code[1] == 0x0f && code[2] == 0x1e && code[3] == 0xfb) {
        in.len = 4;
        in.relo_off = 0;
        return in;
    }

    while (pos < X86_32_INSN_MAX && x86_32_is_legacy_prefix(code[pos])) {
        /* 16-bit ModRM/SIB addressing is intentionally not decoded. */
        if (code[pos] == 0x67) return in;
        if (code[pos] == 0x66) operand_16 = 1;
        pos++;
    }
    if (pos >= X86_32_INSN_MAX) return in;

    uint8_t op = code[pos++];

    /* Near branches with a full 32-bit displacement can be relocated exactly. */
    if (op == 0xe8 || op == 0xe9) {
        if (operand_16 || pos + 4 > X86_32_INSN_MAX) return in;
        in.len = pos + 4;
        in.relo = X86_32_RELO_REL32;
        in.relo_off = pos;
        return in;
    }

    /* Short/loop and far control flow cannot be preserved by a byte copy. */
    if ((op >= 0x70 && op <= 0x7f) || (op >= 0xe0 && op <= 0xe3) || op == 0xeb || op == 0x9a || op == 0xea)
        return in;

    /* Single-byte instructions without an operand. */
    if ((op >= 0x40 && op <= 0x5f) || (op >= 0x90 && op <= 0x97) || op == 0x9c || op == 0x9d || op == 0xc3 ||
        op == 0xc9 || op == 0xcc || op == 0xf4 || op == 0xf5 || (op >= 0xf8 && op <= 0xfd)) {
        in.len = pos;
        in.relo_off = 0;
        return in;
    }

    if (op == 0xc2 || op == 0x6a || (op >= 0xb0 && op <= 0xb7)) {
        int imm = op == 0xc2 ? 2 : 1;
        if (pos + imm > X86_32_INSN_MAX) return in;
        in.len = pos + imm;
        in.relo_off = 0;
        return in;
    }

    if (op == 0x68 || (op >= 0xb8 && op <= 0xbf)) {
        int imm = operand_16 ? 2 : 4;
        if (pos + imm > X86_32_INSN_MAX) return in;
        in.len = pos + imm;
        in.relo_off = 0;
        return in;
    }

    /* Accumulator immediate ALU forms (04/05, 0c/0d, ..., 3c/3d). */
    if (op <= 0x3f && (op & 7) == 4) {
        if (pos + 1 > X86_32_INSN_MAX) return in;
        in.len = pos + 1;
        in.relo_off = 0;
        return in;
    }
    if (op <= 0x3f && (op & 7) == 5) {
        int imm = operand_16 ? 2 : 4;
        if (pos + imm > X86_32_INSN_MAX) return in;
        in.len = pos + imm;
        in.relo_off = 0;
        return in;
    }

    if (op == 0x0f) {
        if (pos >= X86_32_INSN_MAX) return in;
        uint8_t op2 = code[pos++];
        int has_modrm = 0;

        if (op2 >= 0x80 && op2 <= 0x8f) {
            /* A 66 prefix selects rel16; do not pretend it is rel32. */
            if (operand_16 || pos + 4 > X86_32_INSN_MAX) return in;
            in.len = pos + 4;
            in.relo = X86_32_RELO_REL32;
            in.relo_off = pos;
            return in;
        }

        switch (op2) {
            case 0x05: /* syscall */
            case 0x0b: /* ud2 */
            case 0x31: /* rdtsc */
            case 0xa2: /* cpuid */
            case 0xc8 ... 0xcf: /* bswap */
                in.len = pos;
                in.relo_off = 0;
                return in;
            case 0x1f: /* multi-byte nop */
            case 0x40 ... 0x4f: /* cmovcc */
            case 0x90 ... 0x9f: /* setcc */
            case 0xaf: /* imul */
            case 0xb6:
            case 0xb7:
            case 0xbe:
            case 0xbf: /* movzx/movsx */
                has_modrm = 1;
                break;
            default:
                return in;
        }

        if (has_modrm) {
            pos = x86_32_after_modrm(code, pos);
            if (pos < 0) return in;
            in.len = pos;
            in.relo_off = 0;
            return in;
        }
    }

    int has_modrm = 0;
    int imm = 0;
    int require_reg_zero = 0;
    int group_f6_f7 = 0;

    if (op <= 0x3f && (op & 7) <= 3) {
        has_modrm = 1;
    } else {
        switch (op) {
            case 0x69:
                has_modrm = 1;
                imm = operand_16 ? 2 : 4;
                break;
            case 0x6b:
            case 0x80:
            case 0x82:
            case 0x83:
            case 0xc0:
            case 0xc1:
                has_modrm = 1;
                imm = 1;
                break;
            case 0x81:
            case 0xc7:
                has_modrm = 1;
                imm = operand_16 ? 2 : 4;
                if (op == 0xc7) require_reg_zero = 1;
                break;
            case 0xc6:
                has_modrm = 1;
                imm = 1; /* C6 is always imm8, including with a 66 prefix. */
                require_reg_zero = 1;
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
            case 0xd0:
            case 0xd1:
            case 0xd2:
            case 0xd3:
            case 0xfe:
            case 0xff:
                has_modrm = 1;
                if (op == 0x8f) require_reg_zero = 1;
                break;
            case 0xf6:
            case 0xf7:
                has_modrm = 1;
                group_f6_f7 = 1;
                break;
            default:
                return in;
        }
    }

    if (!has_modrm || pos >= X86_32_INSN_MAX) return in;
    uint8_t modrm = code[pos];
    unsigned int reg = (modrm >> 3) & 7;

    if (require_reg_zero && reg != 0) return in;
    if (op == 0xfe && reg > 1) return in;
    if (op == 0xff && !(reg <= 2 || reg == 4 || reg == 6)) return in; /* no far call/jmp */
    if (group_f6_f7) {
        if (reg == 0) imm = op == 0xf6 ? 1 : (operand_16 ? 2 : 4); /* test */
        else if (reg == 1) return in; /* undocumented alias: refuse */
    }

    pos = x86_32_after_modrm(code, pos);
    if (pos < 0 || pos + imm > X86_32_INSN_MAX) return in;
    pos += imm;
    in.len = pos;
    in.relo_off = 0;
    return in;
}

/* ------------------------------------------------------------------ */
/* Hook arena and origin registry                                      */
/* ------------------------------------------------------------------ */

#define X86_32_HOOK_ARENA_SIZE (256 << 10)
#define X86_32_HOOK_MEM_MAX 64

uint8_t x86_32_hook_arena[X86_32_HOOK_ARENA_SIZE] __attribute__((aligned(16), section(".data.x86_hook")));
KP_EXPORT_SYMBOL(x86_32_hook_arena);
static size_t x86_32_hook_arena_used __attribute__((section(".data.x86_hook"))) = 0;
static int x86_32_hook_arena_warned __attribute__((section(".data.x86_hook"))) = 0;

struct x86_32_hook_reg
{
    uint32_t origin;
    int type;
    void *ptr;
};

static struct x86_32_hook_reg x86_32_hook_regs[X86_32_HOOK_MEM_MAX] __attribute__((section(".data.x86_hook")));
static int x86_32_hook_regs_num __attribute__((section(".data.x86_hook"))) = 0;

enum x86_32_mem_type
{
    X86_32_MEM_HOOK = 1,
    X86_32_MEM_CHAIN = 2,
    X86_32_MEM_FP_CHAIN = 3,
};

static void *hook_mem_zalloc(uint32_t origin, int type)
{
    size_t need;
    if (type == X86_32_MEM_HOOK) need = sizeof(hook_t);
    else if (type == X86_32_MEM_CHAIN) need = sizeof(hook_chain_t);
    else need = sizeof(fp_hook_chain_t);
    need = (need + 15u) & ~15u;

    if (need > X86_32_HOOK_ARENA_SIZE - x86_32_hook_arena_used) {
        x86_32_hook_arena_warned = 1;
        return 0;
    }
    if (x86_32_hook_regs_num >= X86_32_HOOK_MEM_MAX) return 0;

    void *p = &x86_32_hook_arena[x86_32_hook_arena_used];
    x86_32_hook_arena_used += need;
    memset(p, 0, need);

    struct x86_32_hook_reg *reg = &x86_32_hook_regs[x86_32_hook_regs_num++];
    reg->origin = origin;
    reg->type = type;
    reg->ptr = p;
    return p;
}

static void *hook_get_mem(uint32_t origin, int type)
{
    for (int i = 0; i < x86_32_hook_regs_num; i++) {
        if (x86_32_hook_regs[i].ptr && x86_32_hook_regs[i].origin == origin && x86_32_hook_regs[i].type == type)
            return x86_32_hook_regs[i].ptr;
    }
    return 0;
}

static int hook_origin_exists(uint32_t origin)
{
    for (int i = 0; i < x86_32_hook_regs_num; i++) {
        if (x86_32_hook_regs[i].ptr && x86_32_hook_regs[i].origin == origin) return 1;
    }
    return 0;
}

static void hook_mem_free(void *p)
{
    for (int i = 0; i < x86_32_hook_regs_num; i++) {
        if (x86_32_hook_regs[i].ptr == p) {
            x86_32_hook_regs[i].origin = 0;
            x86_32_hook_regs[i].type = 0;
            x86_32_hook_regs[i].ptr = 0;
            return;
        }
    }
}

/* ------------------------------------------------------------------ */
/* Prepare / install / uninstall                                       */
/* ------------------------------------------------------------------ */

#define X86_32_CALL_PATCH_SIZE 5

static hook_err_t x86_32_put_jmp_rel32(uint8_t *dst, uint32_t src, uint32_t target)
{
    /* A near rel32 jump wraps modulo 2^32 and therefore reaches every i386 VA. */
    dst[0] = 0xe9;
    x86_32_store32(dst + 1, target - (src + X86_32_CALL_PATCH_SIZE));
    return HOOK_NO_ERR;
}

hook_err_t hook_prepare(hook_t *hook)
{
    if (!hook) return -HOOK_BAD_ADDRESS;
    if (is_bad_address((void *)(uintptr_t)hook->func_addr)) return -HOOK_BAD_ADDRESS;
    if (is_bad_address((void *)(uintptr_t)hook->origin_addr)) return -HOOK_BAD_ADDRESS;
    if (is_bad_address((void *)(uintptr_t)hook->replace_addr)) return -HOOK_BAD_ADDRESS;
    if (is_bad_address((void *)(uintptr_t)hook->relo_addr)) return -HOOK_BAD_RELO;
    if (hook->relo_addr != (uint32_t)(uintptr_t)hook->relo_insts) return -HOOK_BAD_RELO;

    hook->tramp_insts_num = 0;
    hook->relo_insts_num = 0;
    memset(hook->origin_insts, 0, sizeof(hook->origin_insts));
    memset(hook->tramp_insts, 0, sizeof(hook->tramp_insts));
    memset(hook->relo_insts, 0, sizeof(hook->relo_insts));

    const uint8_t *origin = (const uint8_t *)(uintptr_t)hook->origin_addr;
    int covered = 0;
    int count = 0;
    while (covered < X86_32_CALL_PATCH_SIZE) {
        struct x86_32_insn in = x86_32_decode_one(origin + covered);
        if (in.len <= 0 || covered + in.len > X86_32_HOOK_ORIGIN_MAX) return -HOOK_BAD_RELO;
        covered += in.len;
        if (++count > 8) return -HOOK_BAD_RELO;
    }

    hook->tramp_insts_num = covered;
    memcpy(hook->origin_insts, origin, (size_t)covered);
    x86_32_put_jmp_rel32(hook->tramp_insts, hook->origin_addr, hook->replace_addr);

    int cur = 0;
    int relo_off = 0;
    while (cur < covered) {
        struct x86_32_insn in = x86_32_decode_one(origin + cur);
        if (in.len <= 0 || cur + in.len > covered || relo_off + in.len + X86_32_CALL_PATCH_SIZE > X86_32_HOOK_RELO_MAX)
            return -HOOK_BAD_RELO;
        memcpy(hook->relo_insts + relo_off, origin + cur, (size_t)in.len);

        if (in.relo == X86_32_RELO_REL32) {
            uint32_t old_disp = x86_32_load32(origin + cur + in.relo_off);
            uint32_t old_next = hook->origin_addr + (uint32_t)(cur + in.relo_off + 4);
            uint32_t target = old_next + old_disp;

            /* Branches back into the patched/replaced prologue are not safely
             * relocatable.  call-$+5 also observes the copied return address. */
            uint32_t delta = target - hook->origin_addr;
            if (delta <= (uint32_t)covered) return -HOOK_BAD_RELO;

            uint32_t new_next = hook->relo_addr + (uint32_t)(relo_off + in.relo_off + 4);
            x86_32_store32(hook->relo_insts + relo_off + in.relo_off, target - new_next);
        }

        relo_off += in.len;
        cur += in.len;
    }

    x86_32_put_jmp_rel32(hook->relo_insts + relo_off, hook->relo_addr + (uint32_t)relo_off,
                         hook->origin_addr + (uint32_t)covered);
    relo_off += X86_32_CALL_PATCH_SIZE;
    hook->relo_insts_num = relo_off;
    return HOOK_NO_ERR;
}
KP_EXPORT_SYMBOL(hook_prepare);

void hook_install(hook_t *hook)
{
    x86_write_text(hook->origin_addr, hook->tramp_insts, X86_32_CALL_PATCH_SIZE);
}
KP_EXPORT_SYMBOL(hook_install);

void hook_uninstall(hook_t *hook)
{
    x86_write_text(hook->origin_addr, hook->origin_insts, hook->tramp_insts_num);
}
KP_EXPORT_SYMBOL(hook_uninstall);

static inline uint32_t branch_func_addr(uint32_t addr)
{
    return addr;
}

hook_err_t hook(void *func, void *replace, void **backup)
{
    if (!func || !replace || !backup) return -HOOK_BAD_ADDRESS;
    uint32_t origin = branch_func_addr((uint32_t)(uintptr_t)func);
    if (hook_origin_exists(origin)) return -HOOK_DUPLICATED;

    hook_t *hook = hook_mem_zalloc(origin, X86_32_MEM_HOOK);
    if (!hook) return -HOOK_NO_MEM;
    hook->func_addr = (uint32_t)(uintptr_t)func;
    hook->origin_addr = origin;
    hook->replace_addr = (uint32_t)(uintptr_t)replace;
    hook->relo_addr = (uint32_t)(uintptr_t)hook->relo_insts;

    hook_err_t err = hook_prepare(hook);
    if (err) {
        hook_mem_free(hook);
        return err;
    }
    *backup = (void *)(uintptr_t)hook->relo_addr;
    hook_install(hook);
    return HOOK_NO_ERR;
}
KP_EXPORT_SYMBOL(hook);

void unhook(void *func)
{
    if (!func) return;
    uint32_t origin = branch_func_addr((uint32_t)(uintptr_t)func);
    hook_t *hook = hook_get_mem(origin, X86_32_MEM_HOOK);
    if (!hook) return;
    hook_uninstall(hook);
    hook_mem_free(hook);
}
KP_EXPORT_SYMBOL(unhook);

/* ------------------------------------------------------------------ */
/* Shared transit dispatcher                                           */
/* ------------------------------------------------------------------ */

struct x86_32_chain_view
{
    void *chain;
    int32_t items_max;
    chain_item_state *states;
    void **udata;
    void **befores;
    void **afters;
    uint32_t origin;
};

/* The current public fargs layout has 64-bit argument slots.  i386 supplies
 * zero-extended 32-bit arguments and consumes the low 32 bits of the result. */
typedef uint32_t(__attribute__((regparm(0))) *x86_32_origin12_t)(uint32_t, uint32_t, uint32_t, uint32_t, uint32_t,
                                                                uint32_t, uint32_t, uint32_t, uint32_t, uint32_t,
                                                                uint32_t, uint32_t);

static uint32_t x86_32_run_chain(const struct x86_32_chain_view *view, uint32_t *argv, uint32_t argc)
{
    hook_fargs12_t fargs;
    memset(&fargs, 0, sizeof(fargs));
    fargs.chain = view->chain;
    if (argc > 12) argc = 12;
    for (uint32_t i = 0; i < argc; i++) fargs.args[i] = argv[i];

    for (int32_t i = 0; i < view->items_max; i++) {
        if (view->states[i] != CHAIN_ITEM_STATE_READY) continue;
        hook_chain12_callback func = (hook_chain12_callback)view->befores[i];
        if (func) func(&fargs, view->udata[i]);
    }

    if (!fargs.skip_origin) {
        x86_32_origin12_t origin = (x86_32_origin12_t)(uintptr_t)view->origin;
        fargs.ret = origin((uint32_t)fargs.arg0, (uint32_t)fargs.arg1, (uint32_t)fargs.arg2, (uint32_t)fargs.arg3,
                           (uint32_t)fargs.arg4, (uint32_t)fargs.arg5, (uint32_t)fargs.arg6, (uint32_t)fargs.arg7,
                           (uint32_t)fargs.arg8, (uint32_t)fargs.arg9, (uint32_t)fargs.arg10, (uint32_t)fargs.arg11);
    }

    for (int32_t i = view->items_max - 1; i >= 0; i--) {
        if (view->states[i] != CHAIN_ITEM_STATE_READY) continue;
        hook_chain12_callback func = (hook_chain12_callback)view->afters[i];
        if (func) func(&fargs, view->udata[i]);
    }
    return (uint32_t)fargs.ret;
}

__attribute__((noinline, used, regparm(0), force_align_arg_pointer)) static uint32_t
x86_32_inline_dispatch(void *chain_ptr, uint32_t *argv, uint32_t argc)
{
    hook_chain_t *chain = chain_ptr;
    struct x86_32_chain_view view = {
        .chain = chain,
        .items_max = chain->chain_items_max,
        .states = chain->states,
        .udata = chain->udata,
        .befores = chain->befores,
        .afters = chain->afters,
        .origin = chain->hook.relo_addr,
    };
    return x86_32_run_chain(&view, argv, argc);
}

__attribute__((noinline, used, regparm(0), force_align_arg_pointer)) static uint32_t
x86_32_fp_dispatch(void *chain_ptr, uint32_t *argv, uint32_t argc)
{
    fp_hook_chain_t *chain = chain_ptr;
    struct x86_32_chain_view view = {
        .chain = chain,
        .items_max = chain->chain_items_max,
        .states = chain->states,
        .udata = chain->udata,
        .befores = chain->befores,
        .afters = chain->afters,
        .origin = (uint32_t)chain->hook.origin_fp,
    };
    return x86_32_run_chain(&view, argv, argc);
}

/* ------------------------------------------------------------------ */
/* Position-independent transit byte-code emitter                      */
/* ------------------------------------------------------------------ */

struct x86_32_emitter
{
    uint8_t *buf;
    size_t cap;
    size_t len;
};

static int x86_32_emit8(struct x86_32_emitter *e, uint8_t value)
{
    if (e->len >= e->cap) return -1;
    e->buf[e->len++] = value;
    return 0;
}

static int x86_32_emit32(struct x86_32_emitter *e, uint32_t value)
{
    if (e->cap - e->len < 4) return -1;
    x86_32_store32(e->buf + e->len, value);
    e->len += 4;
    return 0;
}

static int x86_32_emit_bytes(struct x86_32_emitter *e, const uint8_t *bytes, size_t count)
{
    if (e->cap - e->len < count) return -1;
    memcpy(e->buf + e->len, bytes, count);
    e->len += count;
    return 0;
}

static int x86_32_emit_stack_adjust(struct x86_32_emitter *e, uint8_t modrm, uint32_t bytes)
{
    if (!bytes) return 0;
    if (bytes > 127) return -1;
    if (x86_32_emit8(e, 0x83) || x86_32_emit8(e, modrm) || x86_32_emit8(e, (uint8_t)bytes)) return -1;
    return 0;
}

static hook_err_t x86_32_emit_transit(uint8_t *transit, size_t cap, uint32_t chain, uint32_t dispatch, uint32_t argc)
{
    if (argc > 12) return -HOOK_BAD_ADDRESS;
    struct x86_32_emitter e = { transit, cap, 0 };
    static const uint8_t prologue[] = {
        0x55,                   /* push %ebp */
        0x89, 0xe5,             /* mov %esp,%ebp */
        0x53, 0x56, 0x57,       /* push %ebx,%esi,%edi */
        0x89, 0xc3,             /* mov %eax,%ebx (chain) */
        0x8d, 0x75, 0x08,       /* lea 8(%ebp),%esi (original argv) */
        0xfc,                   /* cld */
    };
    static const uint8_t set_copy_dest[] = {
        0x89, 0xe7,             /* mov %esp,%edi (argv copy) */
    };

    if (x86_32_emit8(&e, 0xb8) || x86_32_emit32(&e, chain) || /* mov $chain,%eax */
        x86_32_emit_bytes(&e, prologue, sizeof(prologue)) ||
        x86_32_emit_stack_adjust(&e, 0xec, argc * 4) ||        /* sub $bytes,%esp */
        x86_32_emit_bytes(&e, set_copy_dest, sizeof(set_copy_dest)) || x86_32_emit8(&e, 0xb9) ||
        x86_32_emit32(&e, argc) ||                              /* mov $argc,%ecx */
        x86_32_emit8(&e, 0xf3) || x86_32_emit8(&e, 0xa5) ||     /* rep movsl */
        x86_32_emit8(&e, 0x6a) || x86_32_emit8(&e, (uint8_t)argc) || /* push $argc */
        x86_32_emit8(&e, 0x8d) || x86_32_emit8(&e, 0x87) ||
        x86_32_emit32(&e, 0u - argc * 4) ||                     /* lea -bytes(%edi),%eax */
        x86_32_emit8(&e, 0x50) ||                               /* push %eax (argv) */
        x86_32_emit8(&e, 0x53) ||                               /* push %ebx (chain) */
        x86_32_emit8(&e, 0xb8) || x86_32_emit32(&e, dispatch) || /* mov $dispatch,%eax */
        x86_32_emit8(&e, 0xff) || x86_32_emit8(&e, 0xd0) ||     /* call *%eax */
        x86_32_emit8(&e, 0x83) || x86_32_emit8(&e, 0xc4) || x86_32_emit8(&e, 12) ||
        x86_32_emit_stack_adjust(&e, 0xc4, argc * 4)) {         /* add $bytes,%esp */
        return -HOOK_TRANSIT_NO_MEM;
    }

    static const uint8_t epilogue[] = {
        0x5f, 0x5e, 0x5b, 0x5d, /* pop %edi,%esi,%ebx,%ebp */
        0xc3,                   /* ret; EAX is the dispatcher result */
    };
    if (x86_32_emit_bytes(&e, epilogue, sizeof(epilogue))) return -HOOK_TRANSIT_NO_MEM;
    return HOOK_NO_ERR;
}

static hook_err_t hook_chain_prepare(hook_chain_t *chain, int32_t argno)
{
    if (argno < 0) argno = 0;
    if (argno > 12) argno = 12;
    return x86_32_emit_transit((uint8_t *)chain->transit, sizeof(chain->transit), (uint32_t)(uintptr_t)chain,
                               (uint32_t)(uintptr_t)x86_32_inline_dispatch, (uint32_t)argno);
}

/* ------------------------------------------------------------------ */
/* Inline hook chains                                                  */
/* ------------------------------------------------------------------ */

hook_err_t hook_chain_add(hook_chain_t *chain, void *before, void *after, void *udata)
{
    if (!chain) return -HOOK_BAD_ADDRESS;

    /* Scan the complete chain before filling a hole, so duplicates cannot be
     * hidden behind a previously removed entry. */
    for (int i = 0; i < HOOK_CHAIN_NUM; i++) {
        if (chain->states[i] != CHAIN_ITEM_STATE_READY) continue;
        if ((before && chain->befores[i] == before) || (after && chain->afters[i] == after)) return -HOOK_DUPLICATED;
    }

    for (int i = 0; i < HOOK_CHAIN_NUM; i++) {
        if (chain->states[i] != CHAIN_ITEM_STATE_EMPTY) continue;
        chain->states[i] = CHAIN_ITEM_STATE_BUSY;
        __asm__ volatile("" : : : "memory");
        chain->udata[i] = udata;
        chain->befores[i] = before;
        chain->afters[i] = after;
        if (i + 1 > chain->chain_items_max) chain->chain_items_max = i + 1;
        __asm__ volatile("" : : : "memory");
        chain->states[i] = CHAIN_ITEM_STATE_READY;
        return HOOK_NO_ERR;
    }
    return -HOOK_CHAIN_FULL;
}
KP_EXPORT_SYMBOL(hook_chain_add);

void hook_chain_remove(hook_chain_t *chain, void *before, void *after)
{
    if (!chain) return;
    for (int i = 0; i < HOOK_CHAIN_NUM; i++) {
        if (chain->states[i] != CHAIN_ITEM_STATE_READY) continue;
        if ((before && chain->befores[i] == before) || (after && chain->afters[i] == after)) {
            chain->states[i] = CHAIN_ITEM_STATE_BUSY;
            __asm__ volatile("" : : : "memory");
            chain->udata[i] = 0;
            chain->befores[i] = 0;
            chain->afters[i] = 0;
            __asm__ volatile("" : : : "memory");
            chain->states[i] = CHAIN_ITEM_STATE_EMPTY;
            return;
        }
    }
}
KP_EXPORT_SYMBOL(hook_chain_remove);

hook_err_t hook_wrap(void *func, int32_t argno, void *before, void *after, void *udata)
{
    if (is_bad_address(func)) return -HOOK_BAD_ADDRESS;
    if (argno < 0) argno = 0;
    if (argno > 12) argno = 12;

    uint32_t faddr = (uint32_t)(uintptr_t)func;
    uint32_t origin = branch_func_addr(faddr);
    hook_chain_t *chain = hook_get_mem(origin, X86_32_MEM_CHAIN);
    if (chain) return hook_chain_add(chain, before, after, udata);
    if (hook_origin_exists(origin)) return -HOOK_DUPLICATED;

    chain = hook_mem_zalloc(origin, X86_32_MEM_CHAIN);
    if (!chain) return -HOOK_NO_MEM;
    hook_t *hook = &chain->hook;
    hook->func_addr = faddr;
    hook->origin_addr = origin;
    hook->replace_addr = (uint32_t)(uintptr_t)chain->transit;
    hook->relo_addr = (uint32_t)(uintptr_t)hook->relo_insts;

    hook_err_t err = hook_prepare(hook);
    if (err) goto err;
    err = hook_chain_prepare(chain, argno);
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
    uint32_t origin = branch_func_addr((uint32_t)(uintptr_t)func);
    hook_chain_t *chain = hook_get_mem(origin, X86_32_MEM_CHAIN);
    if (!chain) return;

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
/* Function-pointer hooks and chains                                   */
/* ------------------------------------------------------------------ */

void fp_hook(uintptr_t fp_addr, void *replace, void **backup)
{
    if (!fp_addr || !replace || !backup) return;
    void *origin = *(void **)fp_addr;
    *backup = origin;
    x86_write_text((uint32_t)fp_addr, &replace, (int)sizeof(replace));
}
KP_EXPORT_SYMBOL(fp_hook);

void fp_unhook(uintptr_t fp_addr, void *backup)
{
    if (!fp_addr || !backup) return;
    x86_write_text((uint32_t)fp_addr, &backup, (int)sizeof(backup));
}
KP_EXPORT_SYMBOL(fp_unhook);

static hook_err_t fp_chain_add(fp_hook_chain_t *chain, void *before, void *after, void *udata)
{
    for (int i = 0; i < FP_HOOK_CHAIN_NUM; i++) {
        if (chain->states[i] != CHAIN_ITEM_STATE_READY) continue;
        if ((before && chain->befores[i] == before) || (after && chain->afters[i] == after)) return -HOOK_DUPLICATED;
    }
    for (int i = 0; i < FP_HOOK_CHAIN_NUM; i++) {
        if (chain->states[i] != CHAIN_ITEM_STATE_EMPTY) continue;
        chain->states[i] = CHAIN_ITEM_STATE_BUSY;
        __asm__ volatile("" : : : "memory");
        chain->udata[i] = udata;
        chain->befores[i] = before;
        chain->afters[i] = after;
        if (i + 1 > chain->chain_items_max) chain->chain_items_max = i + 1;
        __asm__ volatile("" : : : "memory");
        chain->states[i] = CHAIN_ITEM_STATE_READY;
        return HOOK_NO_ERR;
    }
    return -HOOK_CHAIN_FULL;
}

static void fp_chain_remove(fp_hook_chain_t *chain, void *before, void *after)
{
    for (int i = 0; i < FP_HOOK_CHAIN_NUM; i++) {
        if (chain->states[i] != CHAIN_ITEM_STATE_READY) continue;
        if ((before && chain->befores[i] == before) || (after && chain->afters[i] == after)) {
            chain->states[i] = CHAIN_ITEM_STATE_BUSY;
            __asm__ volatile("" : : : "memory");
            chain->udata[i] = 0;
            chain->befores[i] = 0;
            chain->afters[i] = 0;
            __asm__ volatile("" : : : "memory");
            chain->states[i] = CHAIN_ITEM_STATE_EMPTY;
            return;
        }
    }
}

static hook_err_t fp_chain_prepare(fp_hook_chain_t *chain, int32_t argno)
{
    if (argno < 1) argno = 1; /* i386 syscall entries receive one pt_regs pointer. */
    if (argno > 12) argno = 12;
    return x86_32_emit_transit((uint8_t *)chain->transit, sizeof(chain->transit), (uint32_t)(uintptr_t)chain,
                               (uint32_t)(uintptr_t)x86_32_fp_dispatch, (uint32_t)argno);
}

hook_err_t fp_hook_wrap(uintptr_t fp_addr, int32_t argno, void *before, void *after, void *udata)
{
    if (!fp_addr || is_bad_address((void *)fp_addr)) return -HOOK_BAD_ADDRESS;
    fp_hook_chain_t *chain = hook_get_mem((uint32_t)fp_addr, X86_32_MEM_FP_CHAIN);
    if (chain) return fp_chain_add(chain, before, after, udata);
    if (hook_origin_exists((uint32_t)fp_addr)) return -HOOK_DUPLICATED;

    chain = hook_mem_zalloc((uint32_t)fp_addr, X86_32_MEM_FP_CHAIN);
    if (!chain) return -HOOK_NO_MEM;
    void *origin = *(void **)fp_addr;
    if (is_bad_address(origin)) {
        hook_mem_free(chain);
        return -HOOK_BAD_ADDRESS;
    }
    chain->hook.fp_addr = fp_addr;
    chain->hook.origin_fp = (uint32_t)(uintptr_t)origin;
    chain->hook.replace_addr = (uint32_t)(uintptr_t)chain->transit;

    hook_err_t err = fp_chain_prepare(chain, argno);
    if (err) goto err;
    err = fp_chain_add(chain, before, after, udata);
    if (err) goto err;

    void *replace = chain->transit;
    x86_write_text((uint32_t)fp_addr, &replace, (int)sizeof(replace));
    return HOOK_NO_ERR;
err:
    hook_mem_free(chain);
    return err;
}
KP_EXPORT_SYMBOL(fp_hook_wrap);

void fp_hook_unwrap(uintptr_t fp_addr, void *before, void *after)
{
    if (!fp_addr) return;
    fp_hook_chain_t *chain = hook_get_mem((uint32_t)fp_addr, X86_32_MEM_FP_CHAIN);
    if (!chain) return;

    fp_chain_remove(chain, before, after);
    for (int i = 0; i < FP_HOOK_CHAIN_NUM; i++) {
        if (chain->states[i] != CHAIN_ITEM_STATE_EMPTY) return;
    }
    void *origin = (void *)(uintptr_t)(uint32_t)chain->hook.origin_fp;
    x86_write_text((uint32_t)fp_addr, &origin, (int)sizeof(origin));
    hook_mem_free(chain);
}
KP_EXPORT_SYMBOL(fp_hook_unwrap);

/* ------------------------------------------------------------------ */
/* Region symbols and early initialization                             */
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

int x86_32_hook_mem_init(void)
{
    x86_32_hook_arena_used = 0;
    x86_32_hook_arena_warned = 0;
    x86_32_hook_regs_num = 0;
    memset(x86_32_hook_regs, 0, sizeof(x86_32_hook_regs));
    _kp_hook_start = (uint32_t)(uintptr_t)x86_32_hook_arena;
    _kp_hook_end = _kp_hook_start + X86_32_HOOK_ARENA_SIZE;
    return 0;
}
KP_EXPORT_SYMBOL(x86_32_hook_mem_init);
