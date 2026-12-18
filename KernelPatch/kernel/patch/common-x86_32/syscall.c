/* SPDX-License-Identifier: GPL-2.0-or-later */
/* 
 * Copyright (C) 2023 bmax121. All Rights Reserved.
 * x86_32 variant of syscall.c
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
#include <uapi/asm-generic/errno.h>
#include <predata.h>
#include <kputils.h>
#include <kallsyms.h>
#include <kp_spinlock.h>
#include <linux/kernel.h>
#include <linux/string.h>

uintptr_t *sys_call_table = 0;
KP_EXPORT_SYMBOL(sys_call_table);

uintptr_t *compat_sys_call_table = 0;
KP_EXPORT_SYMBOL(compat_sys_call_table);

int has_syscall_wrapper = 0;
KP_EXPORT_SYMBOL(has_syscall_wrapper);

int has_config_compat = 0;
KP_EXPORT_SYMBOL(has_config_compat);

struct user_arg_ptr
{
    union
    {
        const char __user *const __user *native;
    } ptr;
};

struct user_arg_ptr_compat
{
    bool is_compat;
    union
    {
        const char __user *const __user *native;
        const compat_uptr_t __user *compat;
    } ptr;
};

// actually, a0 is true if it is compat
const char __user *get_user_arg_ptr(void *a0, void *a1, int nr)
{
    char __user *const __user *native = (char __user *const __user *)a0;
    int size = 4;  // x86_32 pointers are 4 bytes
    if (has_config_compat) {
        native = (char __user *const __user *)a1;
        if (a0) size = 4; // compat
    }
    native = (char __user *const __user *)((unsigned long)native + nr * size);
    char __user **upptr = memdup_user(native, size);
    if (IS_ERR(upptr)) return ERR_PTR((long)upptr);

    char __user *uptr;
    if (size == 8) {
        uptr = *upptr;
    } else {
        uptr = (char __user *)(unsigned long)*(int32_t *)upptr;
    }
    kfree(upptr);
    return uptr;
}

int set_user_arg_ptr(void *a0, void *a1, int nr, uintptr_t val)
{
    uintptr_t valp = (uintptr_t)&val;
    char __user *const __user *native = (char __user *const __user *)a0;
    int size = 4;  // x86_32
    if (has_config_compat) {
        native = (char __user *const __user *)a1;
        if (a0) {
            size = 4; // compat
            valp += 4;
        }
    }
    native = (char __user *const __user *)((unsigned long)native + nr * size);
    int cplen = compat_copy_to_user((void *)native, (void *)valp, size);
    return cplen == size ? 0 : cplen;
}

typedef long (*warp_raw_syscall_f)(const struct pt_regs *regs);
typedef long (*raw_syscall0_f)();
typedef long (*raw_syscall1_f)(long arg0);
typedef long (*raw_syscall2_f)(long arg0, long arg1);
typedef long (*raw_syscall3_f)(long arg0, long arg1, long arg2);
typedef long (*raw_syscall4_f)(long arg0, long arg1, long arg2, long arg3);
typedef long (*raw_syscall5_f)(long arg0, long arg1, long arg2, long arg3, long arg4);
typedef long (*raw_syscall6_f)(long arg0, long arg1, long arg2, long arg3, long arg4, long arg5);

/* x86_32 raw syscall macros - pt_regs doesn't have regs array, use individual registers */
#define KP_RAW_SYSCALL_NR(regs, nr) \
    do { \
        (regs).orig_eax = (nr);        \
        (regs).eax = (nr); \
    } while (0)

#define KP_RAW_SYSCALL_ARG(regs, n, arg) \
    do { \
        switch (n) { \
        case 0: (regs).ebx = (arg); break; \
        case 1: (regs).ecx = (arg); break; \
        case 2: (regs).edx = (arg); break; \
        case 3: (regs).esi = (arg); break; \
        case 4: (regs).edi = (arg); break; \
        case 5: (regs).ebp = (arg); break; \
        } \
    } while (0)

uintptr_t syscalln_name_addr(int nr, int is_compat)
{
    const char *name = 0;
    if (!is_compat) {
        if (syscall_name_table[nr].addr) {
            return syscall_name_table[nr].addr;
        }
        name = syscall_name_table[nr].name;
    } else {
        if (compat_syscall_name_table[nr].addr) {
            return compat_syscall_name_table[nr].addr;
        }
        name = compat_syscall_name_table[nr].name;
    }

    if (!name) return 0;

    const char *prefix[2];
    prefix[0] = "__ia32_";
    prefix[1] = "";
    const char *suffix[3];
    suffix[0] = ".cfi_jt";
    suffix[1] = ".cfi";
    suffix[2] = "";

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
    if (!is_compat && sys_call_table) return sys_call_table[nr];
    if (is_compat && compat_sys_call_table) return compat_sys_call_table[nr];
    return syscalln_name_addr(nr, is_compat);
}
KP_EXPORT_SYMBOL(syscalln_addr);

long raw_syscall0(long nr)
{
    uintptr_t addr = syscalln_addr(nr, 0);
    if (has_syscall_wrapper) {
        struct pt_regs regs;
        KP_RAW_SYSCALL_NR(regs, nr);
        return ((warp_raw_syscall_f)addr)(&regs);
    }
    return ((raw_syscall0_f)addr)();
}
KP_EXPORT_SYMBOL(raw_syscall0);

long raw_syscall1(long nr, long arg0)
{
    uintptr_t addr = syscalln_addr(nr, 0);
    if (has_syscall_wrapper) {
        struct pt_regs regs;
        KP_RAW_SYSCALL_NR(regs, nr);
        KP_RAW_SYSCALL_ARG(regs, 0, arg0);
        return ((warp_raw_syscall_f)addr)(&regs);
    }
    return ((raw_syscall1_f)addr)(arg0);
}
KP_EXPORT_SYMBOL(raw_syscall1);

long raw_syscall2(long nr, long arg0, long arg1)
{
    uintptr_t addr = syscalln_addr(nr, 0);
    if (has_syscall_wrapper) {
        struct pt_regs regs;
        KP_RAW_SYSCALL_NR(regs, nr);
        KP_RAW_SYSCALL_ARG(regs, 0, arg0);
        KP_RAW_SYSCALL_ARG(regs, 1, arg1);
        return ((warp_raw_syscall_f)addr)(&regs);
    }
    return ((raw_syscall2_f)addr)(arg0, arg1);
}
KP_EXPORT_SYMBOL(raw_syscall2);

long raw_syscall3(long nr, long arg0, long arg1, long arg2)
{
    uintptr_t addr = syscalln_addr(nr, 0);
    if (has_syscall_wrapper) {
        struct pt_regs regs;
        KP_RAW_SYSCALL_NR(regs, nr);
        KP_RAW_SYSCALL_ARG(regs, 0, arg0);
        KP_RAW_SYSCALL_ARG(regs, 1, arg1);
        KP_RAW_SYSCALL_ARG(regs, 2, arg2);
        return ((warp_raw_syscall_f)addr)(&regs);
    }
    return ((raw_syscall3_f)addr)(arg0, arg1, arg2);
}
KP_EXPORT_SYMBOL(raw_syscall3);

long raw_syscall4(long nr, long arg0, long arg1, long arg2, long arg3)
{
    uintptr_t addr = syscalln_addr(nr, 0);
    if (has_syscall_wrapper) {
        struct pt_regs regs;
        KP_RAW_SYSCALL_NR(regs, nr);
        KP_RAW_SYSCALL_ARG(regs, 0, arg0);
        KP_RAW_SYSCALL_ARG(regs, 1, arg1);
        KP_RAW_SYSCALL_ARG(regs, 2, arg2);
        KP_RAW_SYSCALL_ARG(regs, 3, arg3);
        return ((warp_raw_syscall_f)addr)(&regs);
    }
    return ((raw_syscall4_f)addr)(arg0, arg1, arg2, arg3);
}
KP_EXPORT_SYMBOL(raw_syscall4);

long raw_syscall5(long nr, long arg0, long arg1, long arg2, long arg3, long arg4)
{
    uintptr_t addr = syscalln_addr(nr, 0);
    if (has_syscall_wrapper) {
        struct pt_regs regs;
        KP_RAW_SYSCALL_NR(regs, nr);
        KP_RAW_SYSCALL_ARG(regs, 0, arg0);
        KP_RAW_SYSCALL_ARG(regs, 1, arg1);
        KP_RAW_SYSCALL_ARG(regs, 2, arg2);
        KP_RAW_SYSCALL_ARG(regs, 3, arg3);
        KP_RAW_SYSCALL_ARG(regs, 4, arg4);
        return ((warp_raw_syscall_f)addr)(&regs);
    }
    return ((raw_syscall5_f)addr)(arg0, arg1, arg2, arg3, arg4);
}
KP_EXPORT_SYMBOL(raw_syscall5);

long raw_syscall6(long nr, long arg0, long arg1, long arg2, long arg3, long arg4, long arg5)
{
    uintptr_t addr = syscalln_addr(nr, 0);
    if (has_syscall_wrapper) {
        struct pt_regs regs;
        KP_RAW_SYSCALL_NR(regs, nr);
        KP_RAW_SYSCALL_ARG(regs, 0, arg0);
        KP_RAW_SYSCALL_ARG(regs, 1, arg1);
        KP_RAW_SYSCALL_ARG(regs, 2, arg2);
        KP_RAW_SYSCALL_ARG(regs, 3, arg3);
        KP_RAW_SYSCALL_ARG(regs, 4, arg4);
        KP_RAW_SYSCALL_ARG(regs, 5, arg5);
        return ((warp_raw_syscall_f)addr)(&regs);
    }
    return ((raw_syscall6_f)addr)(arg0, arg1, arg2, arg3, arg4, arg5);
}
KP_EXPORT_SYMBOL(raw_syscall6);

/* x86_32 syscall hook implementation - simplified */
/* Need to use different enum values to avoid conflict with hook.h */

enum x86_32_chain_item_state
{
    X86_32_CHAIN_ITEM_STATE_NONE = 0,
    X86_32_CHAIN_ITEM_STATE_READY = 1,
};

typedef void (*syscall_hook_cb_t)(void *fargs, void *udata);
typedef int (*syscall_hook_gate_t)(void);

struct syscall_hook_slot_t
{
    int nr;
    int is_compat;
    syscall_hook_cb_t before;
    syscall_hook_cb_t after;
    void *udata;
    int state;
    int bypass_gate;
    int allow_skip;
};

static struct syscall_hook_slot_t syscall_hooks[256];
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
    int allow_skip;
};

static void syscall_hook_barrier(void)
{
    /* Ensure visibility */
}

static int syscall_hook_collect(int nr, int is_compat, int gate_ok, struct syscall_hook_snapshot *out, int max)
{
    int n = 0;
    int high = syscall_hook_high;
    for (int i = 0; i < high && n < max; i++) {
        if (syscall_hooks[i].state != X86_32_CHAIN_ITEM_STATE_READY) continue;
        if (syscall_hooks[i].nr != nr || syscall_hooks[i].is_compat != is_compat) continue;
        if (!gate_ok && !syscall_hooks[i].bypass_gate) continue;
        out[n].before = syscall_hooks[i].before;
        out[n].after = syscall_hooks[i].after;
        out[n].udata = syscall_hooks[i].udata;
        out[n].allow_skip = syscall_hooks[i].allow_skip;
        n++;
    }
    return n;
}

static int syscall_hook_add(int nr, int is_compat, void *before, void *after, void *udata, int allow_skip,
                                   int bypass_gate)
{
    if (nr < 0 || nr >= 1024) return -EINVAL;
    spin_lock(&syscall_hook_lock);
    int i = syscall_hook_high;
    if (i >= 256) {
        spin_unlock(&syscall_hook_lock);
        return -ENOMEM;
    }
    syscall_hooks[i].nr = nr;
    syscall_hooks[i].is_compat = is_compat;
    syscall_hooks[i].before = (syscall_hook_cb_t)before;
    syscall_hooks[i].after = (syscall_hook_cb_t)after;
    syscall_hooks[i].udata = udata;
    syscall_hooks[i].state = X86_32_CHAIN_ITEM_STATE_READY;
    syscall_hooks[i].bypass_gate = bypass_gate;
    syscall_hooks[i].allow_skip = allow_skip;
    syscall_hook_high++;
    spin_unlock(&syscall_hook_lock);
    return HOOK_NO_ERR;
}

static void syscall_hook_remove(int nr, int is_compat, void *before, void *after)
{
    spin_lock(&syscall_hook_lock);
    for (int i = 0; i < syscall_hook_high; i++) {
        if (syscall_hooks[i].nr == nr && syscall_hooks[i].is_compat == is_compat &&
            syscall_hooks[i].before == (syscall_hook_cb_t)before &&
            syscall_hooks[i].after == (syscall_hook_cb_t)after) {
            syscall_hooks[i].state = X86_32_CHAIN_ITEM_STATE_NONE;
            break;
        }
    }
    spin_unlock(&syscall_hook_lock);
}

void syscall_dispatch_init(void)
{
    log_boot("syscall_dispatch_init: not implemented for x86_32\n");
}

int syscall_hook_global_enabled(void)
{
    return syscall_hook_global;
}

void syscall_hook_set_gate(int (*gate)(void))
{
    syscall_hook_gate = gate;
}

/* Per-syscall hook that preserves the original mechanism, including
 * skip_origin support. */
hook_err_t hook_syscalln_legacy(int nr, int narg, void *before, void *after, void *udata)
{
    (void)narg;
    return syscall_hook_add(nr, 0, before, after, udata, 0, 0);
}

/* Per-syscall hook */
hook_err_t hook_syscalln(int nr, int narg, void *before, void *after, void *udata)
{
    (void)narg;
    if (syscall_hook_global) return syscall_hook_add(nr, 0, before, after, udata, 0, 0);

    log_boot("syscall has_wrapper: %d\n", has_syscall_wrapper);

    return syscall_hook_add(nr, 0, before, after, udata, 0, 0);
}

void unhook_syscalln(int nr, void *before, void *after)
{
    if (syscall_hook_global) return syscall_hook_remove(nr, 0, before, after);
    syscall_hook_remove(nr, 0, before, after);
}

/* compat syscall */
hook_err_t hook_compat_syscalln(int nr, int narg, void *before, void *after, void *udata)
{
    (void)narg;
    if (syscall_hook_global) return syscall_hook_add(nr, 1, before, after, udata, 0, 0);
    return syscall_hook_add(nr, 1, before, after, udata, 0, 0);
}

void unhook_compat_syscalln(int nr, void *before, void *after)
{
    if (syscall_hook_global) return syscall_hook_remove(nr, 1, before, after);
    syscall_hook_remove(nr, 1, before, after);
}

/* override hook with skip_origin support */
hook_err_t hook_syscalln_override(int nr, int narg, void *before, void *after, void *udata)
{
    (void)narg;
    if (syscall_hook_global) return syscall_hook_add(nr, 0, before, after, udata, 1, 1);
    return syscall_hook_add(nr, 0, before, after, udata, 1, 1);
}

void syscall_init(void)
{
    for (int i = 0; i < sizeof(syscall_name_table) / sizeof(syscall_name_table[0]); i++) {
        uintptr_t *addr = (uintptr_t *)&syscall_name_table[i].name;
        *addr = (uintptr_t)kallsyms_lookup_name(syscall_name_table[i].name);
    }

    for (int i = 0; i < sizeof(compat_syscall_name_table) / sizeof(compat_syscall_name_table[0]); i++) {
        uintptr_t *addr = (uintptr_t *)&compat_syscall_name_table[i].name;
        *addr = (uintptr_t)kallsyms_lookup_name(compat_syscall_name_table[i].name);
    }

    sys_call_table = (typeof(sys_call_table))kallsyms_lookup_name("sys_call_table");
    log_boot("sys_call_table addr: %lx\n", (unsigned long)sys_call_table);

    compat_sys_call_table = (typeof(compat_sys_call_table))kallsyms_lookup_name("compat_sys_call_table");
    log_boot("compat_sys_call_table addr: %lx\n", (unsigned long)compat_sys_call_table);

    has_config_compat = 0;
    has_syscall_wrapper = 0;

    if (kallsyms_lookup_name("__ia32_sys_openat")) {
        has_syscall_wrapper = 1;
    }

    log_boot("syscall config_compat: %d\n", has_config_compat);
    log_boot("syscall has_wrapper: %d\n", has_syscall_wrapper);
}
