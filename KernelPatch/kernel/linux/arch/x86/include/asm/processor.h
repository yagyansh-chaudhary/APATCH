/* SPDX-License-Identifier: GPL-2.0-or-later */
/* x86_64 processor primitives for the KernelPatch payload. */
#ifndef __ASM_PROCESSOR_H
#define __ASM_PROCESSOR_H

#include <stdint.h>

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

/* distance from the top of the kernel stack to the pt_regs frame
 * (defined in patch/common/utils.c, resolved at runtime) */
extern int16_t pt_regs_offset;

#endif
