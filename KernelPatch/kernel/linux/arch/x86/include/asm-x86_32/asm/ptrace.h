/* SPDX-License-Identifier: GPL-2.0-or-later */
/* x86_32 pt_regs for the KernelPatch payload (matches arch/x86 32-bit). */

#ifndef __ASM_PTRACE_H
#define __ASM_PTRACE_H

#include <stdint.h>

struct pt_regs
{
    unsigned long ebx;
    unsigned long ecx;
    unsigned long edx;
    unsigned long esi;
    unsigned long edi;
    unsigned long ebp;
    unsigned long eax;
    unsigned long xds;
    unsigned long xes;
    unsigned long xfs;
    unsigned long xgs;
    unsigned long orig_eax;
    unsigned long eip;
    unsigned long xcs;
    unsigned long eflags;
    unsigned long esp;
    unsigned long xss;
};

/* x86_32 user CS values */
#define X86_USER_CS32 0x23

static inline int compat_user_mode(const struct pt_regs *regs)
{
    return (regs->xcs & 0xffff) == X86_USER_CS32;
}

/* task_pt_regs(task): the frame lives at the top of the task's kernel
 * stack (arch/x86: (struct pt_regs *)(task->stack + THREAD_SIZE) - 1).
 * thread_size is resolved at boot (ksyms/task_cred.c); get_stack comes
 * from asm/current.h. */
#ifndef __ASM_CURRENT_H
#include <asm/current.h>
#endif

static inline struct pt_regs *task_pt_regs(const struct task_struct *task)
{
    return (struct pt_regs *)(thread_size + get_stack(task)) - 1;
}

static inline unsigned long user_stack_pointer(struct pt_regs *regs)
{
    return regs->esp;
}

#endif
