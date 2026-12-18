/* SPDX-License-Identifier: GPL-2.0-or-later */
/* x86_64 cache maintenance for the KernelPatch payload: x86 has coherent
 * I/D caches, so these only need to order the code stores. */
#ifndef __ASM_CACHEFLUSH_H
#define __ASM_CACHEFLUSH_H

#include <stdint.h>

static inline void flush_icache_all(void)
{
    /* serializing instruction orders the text stores */
    unsigned int a, b, c, d;
    __asm__ volatile("cpuid" : "=a"(a), "=b"(b), "=c"(c), "=d"(d) : : "memory");
}

static inline void flush_icache_range(unsigned long start, unsigned long end)
{
    (void)start;
    (void)end;
    flush_icache_all();
}

#endif
