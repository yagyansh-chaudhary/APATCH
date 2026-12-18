/* SPDX-License-Identifier: GPL-2.0-or-later */
/* x86_64 atomics for the KernelPatch payload (GCC builtins lower to the
 * locked instructions; -mgeneral-regs-only keeps SSE out of the way). */
#ifndef __ASM_ATOMIC_H
#define __ASM_ATOMIC_H

#include <stdint.h>
#include <ktypes.h>

/* atomic_t / atomic64_t come from ktypes.h (shared with arm64); GCC
 * builtins lower to the locked instructions. */

#define ATOMIC_INIT(i) \
    {                  \
        (i)            \
    }

#define atomic_read(v) __atomic_load_n(&(v)->counter, __ATOMIC_RELAXED)
#define atomic_set(v, i) __atomic_store_n(&(v)->counter, (i), __ATOMIC_RELAXED)

#define atomic64_read(v) __atomic_load_n(&(v)->counter, __ATOMIC_RELAXED)
#define atomic64_set(v, i) __atomic_store_n(&(v)->counter, (i), __ATOMIC_RELAXED)

static inline void atomic_inc(atomic_t *v)
{
    __atomic_add_fetch(&v->counter, 1, __ATOMIC_RELAXED);
}

static inline void atomic_dec(atomic_t *v)
{
    __atomic_sub_fetch(&v->counter, 1, __ATOMIC_RELAXED);
}

static inline int atomic_inc_return(atomic_t *v)
{
    return __atomic_add_fetch(&v->counter, 1, __ATOMIC_RELAXED);
}

static inline int atomic_dec_return(atomic_t *v)
{
    return __atomic_sub_fetch(&v->counter, 1, __ATOMIC_RELAXED);
}

static inline int atomic_add_return(int i, atomic_t *v)
{
    return __atomic_add_fetch(&v->counter, i, __ATOMIC_RELAXED);
}

static inline void atomic64_inc(atomic64_t *v)
{
    __atomic_add_fetch(&v->counter, 1, __ATOMIC_RELAXED);
}

static inline void atomic64_dec(atomic64_t *v)
{
    __atomic_sub_fetch(&v->counter, 1, __ATOMIC_RELAXED);
}

#endif
