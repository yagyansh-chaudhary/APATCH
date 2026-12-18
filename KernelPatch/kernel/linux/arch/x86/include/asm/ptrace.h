/* SPDX-License-Identifier: GPL-2.0-or-later */
/* x86_64 pt_regs for the KernelPatch payload (matches arch/x86). */
#ifndef __ASM_PTRACE_H
#define __ASM_PTRACE_H

#include <stdint.h>

struct pt_regs
{
    /*
     * C ABI says the regs are only 64-bit on x86_64, and that the
     * asm code uses the 32-bit half of the registers.
     */
    unsigned long r15;
    unsigned long r14;
    unsigned long r13;
    unsigned long r12;
    unsigned long rbp;
    unsigned long rbx;
    /* syscall arguments: rdi, rsi, rdx, r10, r8, r9 (rcx is the return RIP) */
    unsigned long r11;
    unsigned long r10;
    unsigned long r9;
    unsigned long r8;
    unsigned long rax;
    unsigned long rcx;
    unsigned long rdx;
    unsigned long rsi;
    unsigned long rdi;
    /*
     * orig_ax: on syscall entry this holds the syscall number (the kernel
     * writes -1 for interrupts/exceptions); the syscall exit path stores
     * the return value in rax.
     */
    unsigned long orig_ax;
    /* return address / frame state */
    unsigned long rip;
    unsigned long cs;
    unsigned long eflags;
    unsigned long rsp;
    unsigned long ss;
    /* top of stack page (vm86 only) */
};

/* x86_64 user CS values: 0x33 long mode, 0x23 32-bit compat */
#define X86_USER_CS64 0x33
#define X86_USER_CS32 0x23

static inline int compat_user_mode(const struct pt_regs *regs)
{
    return (regs->cs & 0xffff) == X86_USER_CS32;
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
    return regs->rsp;
}

#endif
