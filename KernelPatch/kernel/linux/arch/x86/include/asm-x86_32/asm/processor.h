/* SPDX-License-Identifier: GPL-2.0-or-later */
/* x86_32 processor primitives for the KernelPatch payload. */
#ifndef __ASM_PROCESSOR_H
#define __ASM_PROCESSOR_H

#include <stdint.h>
#include <linux/sched.h>

static inline void cpu_relax(void)
{
    __asm__ volatile("pause" : : : "memory");
}

static inline void sync_core(void)
{
    /* serializing instruction: iret or cpuid; lfence alone is not
     * architecturally serializing on all families */
    unsigned int a, b, c, d;
    __asm__ volatile("cpuid" : "=a"(a), "=b"(b), "=c"(c), "=d"(d) : : "memory");
}

/* x86_32 stack macros */
#define task_stack_page(task) (get_stack(task))

/* distance from the top of the kernel stack to the pt_regs frame
 * (defined in patch/common/utils.c, resolved at runtime) */
extern int16_t pt_regs_offset;

/* x86_32 pt_regs versioning - sizes from kernel versions */
struct pt_regs_lt4419 {
    unsigned long ebx, ecx, edx, esi, edi, ebp;
    unsigned long eax, xds, xes, xfs, xgs;
    unsigned long orig_eax, eip, xcs, eflags, esp, xss;
};

struct pt_regs_lt4140 {
    unsigned long r15, r14, r13, r12, r11, r10, r9, r8;
    unsigned long ebx, ecx, edx, esi, edi, ebp;
    unsigned long eax, xds, xes, xfs, xgs;
    unsigned long orig_eax, eip, xcs, eflags, esp, xss;
};

struct pt_regs_lt5100 {
    unsigned long r15, r14, r13, r12, r11, r10, r9, r8;
    unsigned long ebx, ecx, edx, esi, edi, ebp;
    unsigned long eax, xds, xes, xfs, xgs;
    unsigned long orig_eax, eip, xcs, eflags, esp, xss;
    unsigned long ds, es, fs, gs;
};

#endif
