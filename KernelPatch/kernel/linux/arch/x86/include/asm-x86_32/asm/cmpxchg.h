/* SPDX-License-Identifier: GPL-2.0-or-later */
/* x86_64 cmpxchg for the KernelPatch payload. */
#ifndef __ASM_CMPXCHG_H
#define __ASM_CMPXCHG_H

#include <stdint.h>

/* GCC's __sync builtins emit `lock cmpxchg` on x86; the weak-memory
 * semantics (full barrier) match the kernel's raw cmpxchg expectations. */
#define cmpxchg(ptr, old, new) __sync_val_compare_and_swap((ptr), (old), (new))

#define cmpxchg64(ptr, old, new) __sync_val_compare_and_swap((ptr), (old), (new))

static inline uint64_t xchg64(volatile uint64_t *ptr, uint64_t new)
{
    return __atomic_exchange_n(ptr, new, __ATOMIC_SEQ_CST);
}

/* release/acquire stores and loads for lock primitives */
#define smp_store_release(p, v) __atomic_store_n((p), (v), __ATOMIC_RELEASE)
#define smp_load_acquire(p) __atomic_load_n((p), __ATOMIC_ACQUIRE)

#endif
