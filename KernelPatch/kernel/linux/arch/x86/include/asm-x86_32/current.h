/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * x86_32 current task access for the KernelPatch payload.
 *
 * x86_32 keeps `current` in a per-cpu variable reached through the FS base:
 * FS segment points to the per-cpu area, current_task is at a fixed offset.
 * The per-cpu link offset is resolved once via kallsyms and stored in
 * x86_pcpu_current_off (x86_runtime.c); accesses are then a single
 * `mov %fs:(off)`.
 */
#ifndef __ASM_CURRENT_H
#define __ASM_CURRENT_H

#include <stdint.h>
#include <stdbool.h>
#include <compiler.h>
#include <pgtable_x86_32.h>

struct task_struct;
struct thread_info;

/* per-cpu link offset of current_task in the per-cpu area;
 * resolved at boot by the runtime, zero until then */
extern uint32_t x86_pcpu_current_off;
extern bool x86_pcpu_current_resolved;

/* struct-offset globals shared with ksyms/task_cred.c */
extern int thread_size;
extern int thread_info_in_task;
extern int sp_el0_is_current;
extern int sp_el0_is_thread_info;
extern int task_in_thread_info_offset;
extern int stack_in_task_offset;
extern int stack_end_offset;

register uint32_t current_stack_pointer asm("esp");

static inline struct thread_info *current_thread_info_sp()
{
    return (struct thread_info *)(current_stack_pointer & ~((uint32_t)thread_size - 1));
}

static inline struct task_struct *get_current(void)
{
    struct task_struct *tsk = 0;
    if (x86_pcpu_current_resolved) {
        uint32_t off = x86_pcpu_current_off;
        __asm__ volatile("movl %%fs:(%1), %0" : "=r"(tsk) : "r"(off) : "memory");
    }
    return tsk;
}
#define current get_current()

/* x86_32 has CONFIG_THREAD_INFO_IN_TASK unconditionally: the
 * thread_info is embedded as the first member of task_struct. */
static inline struct thread_info *current_thread_info()
{
    return (struct thread_info *)get_current();
}

static inline struct thread_info *get_task_thread_info(const struct task_struct *task)
{
    return (struct thread_info *)task;
}

static inline unsigned long *get_stack(const struct task_struct *task)
{
    uint32_t addr = (uint32_t)task + stack_in_task_offset;
    return *(unsigned long **)addr;
}

static inline unsigned long *end_of_stack(const struct task_struct *task)
{
    unsigned long sp_end = (unsigned long)get_stack(task);
    sp_end = sp_end + stack_end_offset;
    return (unsigned long *)sp_end;
}

static inline unsigned long *get_current_stack()
{
    return get_stack(current);
}

struct task_ext;
struct task_ext *kf_get_task_ext(const struct task_struct *task);
struct task_ext *kf_task_ext_ensure(struct task_struct *task);

static inline struct task_ext *get_task_ext(const struct task_struct *task)
{
    return kf_get_task_ext(task);
}

static inline struct task_ext *get_current_task_ext()
{
    return get_task_ext(current);
}

#define current_ext get_current_task_ext()

static inline const struct task_struct *override_current(struct task_struct *task)
{
    struct task_struct *old = 0;
    if (x86_pcpu_current_resolved) {
        uint32_t off = x86_pcpu_current_off;
        __asm__ volatile("movl %%fs:(%1), %0" : "=r"(old) : "r"(off) : "memory");
        __asm__ volatile("movl %0, %%fs:(%1)" : : "r"(task), "r"(off) : "memory");
    }
    return old;
}

static inline void revert_current(const struct task_struct *old)
{
    if (x86_pcpu_current_resolved) {
        uint32_t off = x86_pcpu_current_off;
        __asm__ volatile("movl %0, %%fs:(%1)" : : "r"(old), "r"(off) : "memory");
    }
}

#endif
