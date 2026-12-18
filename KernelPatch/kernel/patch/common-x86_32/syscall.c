/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * Copyright (C) 2023 bmax121. All Rights Reserved.
 * Native i386 syscall dispatch and raw-call support.
 */

#include "syscall.h"

#include <cache.h>
#include <ktypes.h>
#include <hook.h>
#include <common.h>
#include <linux/string.h>
#include <symbol.h>
#include <uapi/asm-generic/errno.h>
#include <asm-generic/compat.h>
#include <linux/slab.h>
#include <linux/err.h>
#include <predata.h>
#include <kputils.h>
#include <kallsyms.h>
#include <kp_spinlock.h>
#include <linux/kernel.h>

uintptr_t *sys_call_table = 0;
KP_EXPORT_SYMBOL(sys_call_table);

uintptr_t *compat_sys_call_table = 0;
KP_EXPORT_SYMBOL(compat_sys_call_table);

int has_syscall_wrapper = 0;
KP_EXPORT_SYMBOL(has_syscall_wrapper);

int has_config_compat = 0;
KP_EXPORT_SYMBOL(has_config_compat);

#define SYSCALL_NAME_TABLE_SIZE ((int)(sizeof(syscall_name_table) / sizeof(syscall_name_table[0])))
#define COMPAT_SYSCALL_NAME_TABLE_SIZE \
    ((int)(sizeof(compat_syscall_name_table) / sizeof(compat_syscall_name_table[0])))

/* get/set_user_arg_ptr use the common supercmd convention: a0 is the compat
 * flag and a1 is the native argv vector. Native i386 vectors contain u32
 * pointers even though the payload's uintptr_t is also 32 bits. */
const char __user *get_user_arg_ptr(void *a0, void *a1, int nr)
{
    (void)a0;
    if (nr < 0) return ERR_PTR(-EINVAL);

    const uint32_t __user *argv = (const uint32_t __user *)a1;
    if (!argv) return ERR_PTR(-EINVAL);

    uint32_t *entry = memdup_user(argv + nr, sizeof(*entry));
    if (IS_ERR(entry)) return (const char __user *)entry;
    if (!entry) return ERR_PTR(-ENOMEM);

    const char __user *result = (const char __user *)(uintptr_t)*entry;
    kfree(entry);
    return result;
}

int set_user_arg_ptr(void *a0, void *a1, int nr, uintptr_t val)
{
    (void)a0;
    if (nr < 0 || !a1) return -EINVAL;

    uint32_t __user *argv = (uint32_t __user *)a1;
    uint32_t value = (uint32_t)val;
    int copied = compat_copy_to_user(argv + nr, &value, sizeof(value));
    return copied == sizeof(value) ? 0 : -EFAULT;
}

typedef long (*warp_raw_syscall_f)(const struct pt_regs *regs);
typedef long (*raw_syscall0_f)(void);
typedef long (*raw_syscall1_f)(long arg0);
typedef long (*raw_syscall2_f)(long arg0, long arg1);
typedef long (*raw_syscall3_f)(long arg0, long arg1, long arg2);
typedef long (*raw_syscall4_f)(long arg0, long arg1, long arg2, long arg3);
typedef long (*raw_syscall5_f)(long arg0, long arg1, long arg2, long arg3, long arg4);
typedef long (*raw_syscall6_f)(long arg0, long arg1, long arg2, long arg3, long arg4, long arg5);

static inline int syscall_nr_valid(int nr)
{
    return nr >= 0 && nr < __NR_syscalls;
}

uintptr_t syscalln_name_addr(int nr, int is_compat)
{
    if (nr < 0) return 0;
    if (!is_compat && nr >= SYSCALL_NAME_TABLE_SIZE) return 0;
    if (is_compat && nr >= COMPAT_SYSCALL_NAME_TABLE_SIZE) return 0;

    const char *name;
    if (!is_compat) {
        if (syscall_name_table[nr].addr) return syscall_name_table[nr].addr;
        name = syscall_name_table[nr].name;
    } else {
        if (compat_syscall_name_table[nr].addr) return compat_syscall_name_table[nr].addr;
        name = compat_syscall_name_table[nr].name;
    }
    if (!name) return 0;

    /* CONFIG_X86_32 kernels expose native pt_regs wrappers as __ia32_sys_*.
     * Keep the unprefixed lookup for pre-wrapper kernels. */
    const char *prefix[] = { "__ia32_", "" };
    const char *suffix[] = { ".cfi_jt", ".cfi", "" };
    uintptr_t addr = 0;
    char buffer[256];

    for (int i = 0; i < 2; i++) {
        for (int j = 0; j < 3; j++) {
            snprintf(buffer, sizeof(buffer), "%s%s%s", prefix[i], name, suffix[j]);
            addr = kallsyms_lookup_name(buffer);
            if (addr) break;
        }
        if (addr) break;
    }

    if (!is_compat) {
        syscall_name_table[nr].addr = addr;
    } else {
        compat_syscall_name_table[nr].addr = addr;
    }
    return addr;
}
KP_EXPORT_SYMBOL(syscalln_name_addr);

uintptr_t syscalln_addr(int nr, int is_compat)
{
    if (!syscall_nr_valid(nr)) return 0;
    if (!is_compat && sys_call_table) return sys_call_table[nr];
    if (is_compat && compat_sys_call_table) return compat_sys_call_table[nr];
    return syscalln_name_addr(nr, is_compat);
}
KP_EXPORT_SYMBOL(syscalln_addr);

static long raw_syscalln(long nr, int narg, long arg0, long arg1, long arg2, long arg3, long arg4, long arg5)
{
    uintptr_t addr = syscalln_addr((int)nr, 0);
    if (!addr) return -ENOSYS;

    if (has_syscall_wrapper) {
        /* A wrapper consumes a real int 0x80 frame. Do not leave segment,
         * stack, or argument fields uninitialized: some handlers inspect more
         * than the nominal argument count (and diagnostics inspect orig_eax). */
        struct pt_regs regs;
        memset(&regs, 0, sizeof(regs));
        regs.orig_eax = (uint32_t)nr;
        regs.eax = (uint32_t)nr;
        regs.ebx = (uint32_t)arg0;
        regs.ecx = (uint32_t)arg1;
        regs.edx = (uint32_t)arg2;
        regs.esi = (uint32_t)arg3;
        regs.edi = (uint32_t)arg4;
        regs.ebp = (uint32_t)arg5;
        return ((warp_raw_syscall_f)addr)(&regs);
    }

    switch (narg) {
    case 0:
        return ((raw_syscall0_f)addr)();
    case 1:
        return ((raw_syscall1_f)addr)(arg0);
    case 2:
        return ((raw_syscall2_f)addr)(arg0, arg1);
    case 3:
        return ((raw_syscall3_f)addr)(arg0, arg1, arg2);
    case 4:
        return ((raw_syscall4_f)addr)(arg0, arg1, arg2, arg3);
    case 5:
        return ((raw_syscall5_f)addr)(arg0, arg1, arg2, arg3, arg4);
    case 6:
        return ((raw_syscall6_f)addr)(arg0, arg1, arg2, arg3, arg4, arg5);
    default:
        return -EINVAL;
    }
}

long raw_syscall0(long nr)
{
    return raw_syscalln(nr, 0, 0, 0, 0, 0, 0, 0);
}
KP_EXPORT_SYMBOL(raw_syscall0);

long raw_syscall1(long nr, long arg0)
{
    return raw_syscalln(nr, 1, arg0, 0, 0, 0, 0, 0);
}
KP_EXPORT_SYMBOL(raw_syscall1);

long raw_syscall2(long nr, long arg0, long arg1)
{
    return raw_syscalln(nr, 2, arg0, arg1, 0, 0, 0, 0);
}
KP_EXPORT_SYMBOL(raw_syscall2);

long raw_syscall3(long nr, long arg0, long arg1, long arg2)
{
    return raw_syscalln(nr, 3, arg0, arg1, arg2, 0, 0, 0);
}
KP_EXPORT_SYMBOL(raw_syscall3);

long raw_syscall4(long nr, long arg0, long arg1, long arg2, long arg3)
{
    return raw_syscalln(nr, 4, arg0, arg1, arg2, arg3, 0, 0);
}
KP_EXPORT_SYMBOL(raw_syscall4);

long raw_syscall5(long nr, long arg0, long arg1, long arg2, long arg3, long arg4)
{
    return raw_syscalln(nr, 5, arg0, arg1, arg2, arg3, arg4, 0);
}
KP_EXPORT_SYMBOL(raw_syscall5);

long raw_syscall6(long nr, long arg0, long arg1, long arg2, long arg3, long arg4, long arg5)
{
    return raw_syscalln(nr, 6, arg0, arg1, arg2, arg3, arg4, arg5);
}
KP_EXPORT_SYMBOL(raw_syscall6);

hook_err_t fp_wrap_syscalln(int nr, int narg, int is_compat, void *before, void *after, void *udata)
{
    if (!syscall_nr_valid(nr)) return -EINVAL;
    uintptr_t *table = is_compat ? compat_sys_call_table : sys_call_table;
    if (!table) return -HOOK_BAD_ADDRESS;
    if (has_syscall_wrapper) narg = 1;
    return fp_hook_wrap((uintptr_t)(table + nr), narg, before, after, udata);
}
KP_EXPORT_SYMBOL(fp_wrap_syscalln);

void fp_unwrap_syscalln(int nr, int is_compat, void *before, void *after)
{
    if (!syscall_nr_valid(nr)) return;
    uintptr_t *table = is_compat ? compat_sys_call_table : sys_call_table;
    if (!table) return;
    fp_hook_unwrap((uintptr_t)(table + nr), before, after);
}
KP_EXPORT_SYMBOL(fp_unwrap_syscalln);

hook_err_t inline_wrap_syscalln(int nr, int narg, int is_compat, void *before, void *after, void *udata)
{
    if (!syscall_nr_valid(nr)) return -EINVAL;
    uintptr_t addr = syscalln_name_addr(nr, is_compat);
    if (!addr) return -HOOK_BAD_ADDRESS;
    if (has_syscall_wrapper) narg = 1;
    return hook_wrap((void *)addr, narg, before, after, udata);
}
KP_EXPORT_SYMBOL(inline_wrap_syscalln);

void inline_unwrap_syscalln(int nr, int is_compat, void *before, void *after)
{
    if (!syscall_nr_valid(nr)) return;
    uintptr_t addr = syscalln_name_addr(nr, is_compat);
    if (addr) hook_unwrap((void *)addr, before, after);
}
KP_EXPORT_SYMBOL(inline_unwrap_syscalln);

/* One ia32_sys_call(regs, nr) hook fans out to native per-syscall callbacks.
 * Unlike x86_64's IA32 emulation path, native int 0x80 is never marked compat. */
#define SYSCALL_HOOK_SLOT_NUM 64
#define SYSCALL_HOOK_MAX_MATCH 16

typedef void (*syscall_hook_cb_t)(void *fargs, void *udata);
typedef int (*syscall_hook_gate_t)(void);

typedef struct
{
    int32_t nr;
    int32_t is_compat;
    void *before;
    void *after;
    void *udata;
    int8_t allow_skip;
    int8_t bypass_gate;
    volatile int8_t state;
} syscall_hook_slot_t;

static syscall_hook_slot_t syscall_hooks[SYSCALL_HOOK_SLOT_NUM];
static volatile int syscall_hook_high = 0;
static volatile int syscall_hook_global = 0;
static volatile int syscall_hook_handler_granular = 0;
static syscall_hook_gate_t syscall_hook_gate = 0;
static spinlock_t syscall_hook_lock;

struct syscall_hook_snapshot
{
    syscall_hook_cb_t before;
    syscall_hook_cb_t after;
    void *udata;
    int8_t allow_skip;
};

static void syscall_hook_barrier(void)
{
    /* x86 TSO plus a compiler barrier publishes READY after all slot fields. */
    __asm__ volatile("" ::: "memory");
}

static int syscall_hook_collect(int nr, int is_compat, int gate_ok, struct syscall_hook_snapshot *out, int max)
{
    int n = 0;
    int high = syscall_hook_high;
    if (high > SYSCALL_HOOK_SLOT_NUM) high = SYSCALL_HOOK_SLOT_NUM;

    for (int i = 0; i < high; i++) {
        if (syscall_hooks[i].state != CHAIN_ITEM_STATE_READY) continue;
        if (syscall_hooks[i].nr != nr || syscall_hooks[i].is_compat != is_compat) continue;
        if (!gate_ok && !syscall_hooks[i].bypass_gate) continue;
        if (n >= max) break;
        out[n].before = (syscall_hook_cb_t)syscall_hooks[i].before;
        out[n].after = (syscall_hook_cb_t)syscall_hooks[i].after;
        out[n].udata = syscall_hooks[i].udata;
        out[n].allow_skip = syscall_hooks[i].allow_skip;
        n++;
    }
    return n;
}

static hook_err_t syscall_hook_add(int nr, int is_compat, void *before, void *after, void *udata, int allow_skip,
                                   int bypass_gate)
{
    if (!syscall_nr_valid(nr)) return -EINVAL;

    unsigned long flags = kp_private_spin_lock(&syscall_hook_lock);
    for (int i = 0; i < SYSCALL_HOOK_SLOT_NUM; i++) {
        if (syscall_hooks[i].state != CHAIN_ITEM_STATE_READY) continue;
        if (syscall_hooks[i].nr != nr || syscall_hooks[i].is_compat != is_compat) continue;
        if ((before && syscall_hooks[i].before == before) || (after && syscall_hooks[i].after == after)) {
            kp_private_spin_unlock(&syscall_hook_lock, flags);
            return -HOOK_DUPLICATED;
        }
    }

    for (int i = 0; i < SYSCALL_HOOK_SLOT_NUM; i++) {
        if (syscall_hooks[i].state != CHAIN_ITEM_STATE_EMPTY) continue;
        syscall_hooks[i].state = CHAIN_ITEM_STATE_BUSY;
        syscall_hook_barrier();
        syscall_hooks[i].nr = nr;
        syscall_hooks[i].is_compat = is_compat;
        syscall_hooks[i].udata = udata;
        syscall_hooks[i].before = before;
        syscall_hooks[i].after = after;
        syscall_hooks[i].allow_skip = allow_skip;
        syscall_hooks[i].bypass_gate = bypass_gate;
        syscall_hook_barrier();
        syscall_hooks[i].state = CHAIN_ITEM_STATE_READY;
        if (i + 1 > syscall_hook_high) syscall_hook_high = i + 1;
        kp_private_spin_unlock(&syscall_hook_lock, flags);
        logkv("i386 syscall hook add: nr %d compat %d, %llx, %llx\n", nr, is_compat, (uint64_t)(uintptr_t)before,
              (uint64_t)(uintptr_t)after);
        return HOOK_NO_ERR;
    }

    kp_private_spin_unlock(&syscall_hook_lock, flags);
    return -HOOK_CHAIN_FULL;
}

static void syscall_hook_remove(int nr, int is_compat, void *before, void *after)
{
    unsigned long flags = kp_private_spin_lock(&syscall_hook_lock);
    for (int i = 0; i < SYSCALL_HOOK_SLOT_NUM; i++) {
        if (syscall_hooks[i].state != CHAIN_ITEM_STATE_READY) continue;
        if (syscall_hooks[i].nr != nr || syscall_hooks[i].is_compat != is_compat) continue;
        int match = 0;
        if (before && syscall_hooks[i].before == before) match = 1;
        if (after && syscall_hooks[i].after == after) match = 1;
        if (!match) continue;

        syscall_hooks[i].state = CHAIN_ITEM_STATE_BUSY;
        syscall_hook_barrier();
        syscall_hooks[i].udata = 0;
        syscall_hooks[i].before = 0;
        syscall_hooks[i].after = 0;
        syscall_hooks[i].allow_skip = 0;
        syscall_hooks[i].bypass_gate = 0;
        syscall_hook_barrier();
        syscall_hooks[i].state = CHAIN_ITEM_STATE_EMPTY;
        break;
    }
    kp_private_spin_unlock(&syscall_hook_lock, flags);
}

int syscall_hook_global_enabled(void)
{
    return syscall_hook_global;
}
KP_EXPORT_SYMBOL(syscall_hook_global_enabled);

void syscall_hook_set_gate(int (*gate)(void))
{
    syscall_hook_gate = gate;
}
KP_EXPORT_SYMBOL(syscall_hook_set_gate);

static long syscall_dispatch_nr(struct pt_regs *regs, unsigned long scno)
{
    long nr = (long)(uint32_t)scno;
    if (!syscall_nr_valid((int)nr)) nr = (long)(int32_t)regs->orig_eax;
    return nr;
}

static void syscall_dispatch_before(hook_fargs8_t *args, void *udata)
{
    (void)udata;
    struct pt_regs *regs = (struct pt_regs *)(uintptr_t)args->arg0;
    if (!regs || !syscall_hook_high) return;

    long nr = syscall_dispatch_nr(regs, (unsigned long)args->arg1);
    if (!syscall_nr_valid((int)nr)) return;

    int gate_ok = 1;
    if (syscall_hook_gate) gate_ok = syscall_hook_gate() ? 1 : 0;

    struct syscall_hook_snapshot snap[SYSCALL_HOOK_MAX_MATCH];
    int n = syscall_hook_collect((int)nr, 0, gate_ok, snap, SYSCALL_HOOK_MAX_MATCH);
    if (!n) return;

    /* ia32_sys_call's nr is not a syscall argument. A callback may only change
     * the live EBX..EBP frame through syscall_argn(), never this dispatcher arg. */
    uint64_t keep_arg1 = args->arg1;
    args->skip_origin = 0;
    args->ret = 0;

    int can_skip = 0;
    for (int i = 0; i < n; i++) {
        if (snap[i].allow_skip) can_skip = 1;
        if (snap[i].before) snap[i].before(args, snap[i].udata);
    }
    args->arg1 = keep_arg1;

    if (!(args->skip_origin && can_skip && syscall_hook_handler_granular)) args->skip_origin = 0;
}

static void syscall_dispatch_after(hook_fargs8_t *args, void *udata)
{
    (void)udata;
    struct pt_regs *regs = (struct pt_regs *)(uintptr_t)args->arg0;
    if (!regs || !syscall_hook_high) return;

    long nr = syscall_dispatch_nr(regs, (unsigned long)args->arg1);
    if (!syscall_nr_valid((int)nr)) return;

    int gate_ok = 1;
    if (syscall_hook_gate) gate_ok = syscall_hook_gate() ? 1 : 0;

    struct syscall_hook_snapshot snap[SYSCALL_HOOK_MAX_MATCH];
    int n = syscall_hook_collect((int)nr, 0, gate_ok, snap, SYSCALL_HOOK_MAX_MATCH);
    if (!n) return;

    /* ia32_sys_call returns long; the transit propagates args->ret to EAX. */
    for (int i = n - 1; i >= 0; i--) {
        if (snap[i].after) snap[i].after(args, snap[i].udata);
    }
}

void syscall_dispatch_init(void)
{
    if (syscall_hook_global) return;
    if (!has_syscall_wrapper) {
        log_boot("i386 syscall dispatcher: no __ia32 wrappers, using per-syscall hooks\n");
        return;
    }

    uintptr_t addr = kallsyms_lookup_name("ia32_sys_call");
    if (!addr) {
        log_boot("i386 syscall dispatcher: ia32_sys_call unavailable, using per-syscall hooks\n");
        return;
    }

    hook_err_t err = hook_wrap8((void *)addr, syscall_dispatch_before, syscall_dispatch_after, 0);
    if (err) {
        log_boot("i386 syscall dispatcher: hook ia32_sys_call error %d, using per-syscall hooks\n", err);
        return;
    }

    syscall_hook_handler_granular = 1;
    syscall_hook_barrier();
    syscall_hook_global = 1;
    log_boot("i386 syscall dispatcher: hooked ia32_sys_call at %llx\n", (uint64_t)addr);
}
KP_EXPORT_SYMBOL(syscall_dispatch_init);

hook_err_t hook_syscalln(int nr, int narg, void *before, void *after, void *udata)
{
    if (syscall_hook_global) return syscall_hook_add(nr, 0, before, after, udata, 0, 0);
    if (sys_call_table) return fp_wrap_syscalln(nr, narg, 0, before, after, udata);
    return inline_wrap_syscalln(nr, narg, 0, before, after, udata);
}
KP_EXPORT_SYMBOL(hook_syscalln);

void unhook_syscalln(int nr, void *before, void *after)
{
    if (syscall_hook_global) {
        syscall_hook_remove(nr, 0, before, after);
        return;
    }
    if (sys_call_table) {
        fp_unwrap_syscalln(nr, 0, before, after);
        return;
    }
    inline_unwrap_syscalln(nr, 0, before, after);
}
KP_EXPORT_SYMBOL(unhook_syscalln);

hook_err_t hook_compat_syscalln(int nr, int narg, void *before, void *after, void *udata)
{
    if (!has_config_compat) return -EOPNOTSUPP;
    if (syscall_hook_global) return syscall_hook_add(nr, 1, before, after, udata, 0, 0);
    if (compat_sys_call_table) return fp_wrap_syscalln(nr, narg, 1, before, after, udata);
    return inline_wrap_syscalln(nr, narg, 1, before, after, udata);
}
KP_EXPORT_SYMBOL(hook_compat_syscalln);

void unhook_compat_syscalln(int nr, void *before, void *after)
{
    if (!has_config_compat) return;
    if (syscall_hook_global) {
        syscall_hook_remove(nr, 1, before, after);
        return;
    }
    if (compat_sys_call_table) {
        fp_unwrap_syscalln(nr, 1, before, after);
        return;
    }
    inline_unwrap_syscalln(nr, 1, before, after);
}
KP_EXPORT_SYMBOL(unhook_compat_syscalln);

hook_err_t hook_syscalln_override(int nr, int narg, void *before, void *after, void *udata)
{
    /* The supercall authenticates independently of the SU uid gate. */
    if (syscall_hook_global && syscall_hook_handler_granular)
        return syscall_hook_add(nr, 0, before, after, udata, 1, 1);
    if (sys_call_table) return fp_wrap_syscalln(nr, narg, 0, before, after, udata);
    return inline_wrap_syscalln(nr, narg, 0, before, after, udata);
}
KP_EXPORT_SYMBOL(hook_syscalln_override);

hook_err_t hook_syscalln_legacy(int nr, int narg, void *before, void *after, void *udata)
{
    if (sys_call_table) return fp_wrap_syscalln(nr, narg, 0, before, after, udata);
    return inline_wrap_syscalln(nr, narg, 0, before, after, udata);
}
KP_EXPORT_SYMBOL(hook_syscalln_legacy);

void syscall_init(void)
{
    spin_lock_init(&syscall_hook_lock);

    for (int i = 0; i < SYSCALL_NAME_TABLE_SIZE; i++) {
        uintptr_t *name = (uintptr_t *)&syscall_name_table[i].name;
        *name = link2runtime(*name);
    }
    for (int i = 0; i < COMPAT_SYSCALL_NAME_TABLE_SIZE; i++) {
        uintptr_t *name = (uintptr_t *)&compat_syscall_name_table[i].name;
        *name = link2runtime(*name);
    }

    /* Native i386 uses ia32_sys_call_table. sys_call_table is retained as a
     * fallback for kernels/configurations that expose only the generic alias. */
    sys_call_table = (uintptr_t *)kallsyms_lookup_name("ia32_sys_call_table");
    if (!sys_call_table) sys_call_table = (uintptr_t *)kallsyms_lookup_name("sys_call_table");
    log_boot("i386 sys_call_table addr: %llx\n", (uint64_t)(uintptr_t)sys_call_table);

    compat_sys_call_table = 0;
    has_config_compat = 0;
    has_syscall_wrapper = kallsyms_lookup_name("__ia32_sys_openat") ? 1 : 0;

    log_boot("i386 syscall config_compat: %d\n", has_config_compat);
    log_boot("i386 syscall has_wrapper: %d\n", has_syscall_wrapper);
}
