/* SPDX-License-Identifier: GPL-2.0-or-later */
/* 
 * Copyright (C) 2023 bmax121. All Rights Reserved.
 * x86_32 symbol definitions for the payload
 */

#include <common.h>
#include <log.h>
#include <hook.h>
#include <kallsyms.h>
#include <kputils.h>
#include <linux/sched.h>
#include <linux/uaccess.h>
#include <asm/current.h>

/* Kernel version and patch version */
uint32_t kver = 0;
KP_EXPORT_SYMBOL(kver);

uint32_t kpver = 0;
KP_EXPORT_SYMBOL(kpver);

/* Memory region boundaries */
uint64_t _kp_region_start = 0;
KP_EXPORT_SYMBOL(_kp_region_start);

uint64_t _kp_region_end = 0;
KP_EXPORT_SYMBOL(_kp_region_end);

uint64_t _kp_extra_start = 0;
KP_EXPORT_SYMBOL(_kp_extra_start);

uint64_t _kp_extra_end = 0;
KP_EXPORT_SYMBOL(_kp_extra_end);

uint64_t _kp_hook_start = 0;
KP_EXPORT_SYMBOL(_kp_hook_start);

uint64_t _kp_hook_end = 0;
KP_EXPORT_SYMBOL(_kp_hook_end);

uint64_t _kp_rox_start = 0;
KP_EXPORT_SYMBOL(_kp_rox_start);

uint64_t _kp_rox_end = 0;
KP_EXPORT_SYMBOL(_kp_rox_end);

/* Kernel virtual address base */
uint32_t kernel_va = 0;
KP_EXPORT_SYMBOL(kernel_va);

/* Task structure offsets */
int task_ext_size = 0;
KP_EXPORT_SYMBOL(task_ext_size);

int stack_in_task_offset = 0;
KP_EXPORT_SYMBOL(stack_in_task_offset);

int thread_size = 0;
KP_EXPORT_SYMBOL(thread_size);

int x86_pcpu_current_off = 0;
KP_EXPORT_SYMBOL(x86_pcpu_current_off);

/* Function pointers - stubs that will be resolved at runtime */
void (*printk)(const char *fmt, ...) = 0;
KP_EXPORT_SYMBOL(printk);

void *kallsyms_lookup_name = 0;
KP_EXPORT_SYMBOL(kallsyms_lookup_name);

void log_boot(const char *fmt, ...)
{
    /* Stub - will be resolved at runtime */
}
KP_EXPORT_SYMBOL(log_boot);

int hook(const void *target, const void *handler, void **orig)
{
    (void)target; (void)handler; (void)orig;
    return 0;
}
KP_EXPORT_SYMBOL(hook);

void extra_event_init_args(const char *event, const char *args)
{
    (void)event; (void)args;
    /* Stub - will be resolved at runtime */
}
KP_EXPORT_SYMBOL(extra_event_init_args);

void *memdup_user(const void __user *src, size_t len)
{
    (void)src; (void)len;
    return 0;
}
KP_EXPORT_SYMBOL(memdup_user);

void kfree(const void *ptr)
{
    (void)ptr;
}
KP_EXPORT_SYMBOL(kfree);

int compat_copy_to_user(void __user *to, const void *from, int n)
{
    (void)to; (void)from; (void)n;
    return 0;
}
KP_EXPORT_SYMBOL(compat_copy_to_user);

int copy_arg_to_user(void __user *to, const void *from, int n)
{
    (void)to; (void)from; (void)n;
    return 0;
}
KP_EXPORT_SYMBOL(copy_arg_to_user);

void *get_stack(struct task_struct *task)
{
    (void)task;
    return 0;
}
KP_EXPORT_SYMBOL(get_stack);

struct task_struct *current = 0;
KP_EXPORT_SYMBOL(current);
