/* SPDX-License-Identifier: GPL-2.0-or-later */
/* x86_32 pt_regs for the KernelPatch payload (matches arch/x86 32-bit). */

#ifndef __ASM_X86_32_PTRACE_H
#define __ASM_X86_32_PTRACE_H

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

static inline unsigned long user_stack_pointer(struct pt_regs *regs)
{
    return regs->esp;
}

#endif
