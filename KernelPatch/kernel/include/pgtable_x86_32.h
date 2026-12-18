/* SPDX-License-Identifier: GPL-2.0-or-later */
/* 
 * Copyright (C) 2023 bmax121. All Rights Reserved.
 * 32-bit variant of pgtable.h for x86_32 port
 */

#ifndef _KP_PGTABLE_X86_32_H_
#define _KP_PGTABLE_X86_32_H_

#include <ktypes.h>

/* x86_32 PTE bits (2-level paging with PAE, 4K pages) */
#define PTE_VALID    (1ul << 0)   /* Present */
#define PTE_WRITE    (1ul << 1)   /* R/W: set means writable */
#define PTE_USER     (1ul << 2)   /* U/S */
#define PTE_AF       (1ul << 5)   /* Accessed */
#define PTE_DIRTY    (1ul << 6)   /* Dirty */
#define PTE_GLOBAL   (1ul << 7)   /* Global: not flushed by a CR3 reload (PGE) */
#define PTE_PXN      (1ul << 63)  /* NX (No-Execute) - only valid with PAE/NX */
#define PTE_SHARED   (0)
#define PTE_GP       (0)
#define PTE_TABLE_BIT (1ul << 0)

#define pte_valid_cont(pte) 0

#define CONT_PTES      1
#define CONT_PTE_MASK  (~0ul)

#define sev() asm volatile("" ::: "memory")
#define wfe() asm volatile("pause" ::: "memory")
#define wfi() asm volatile("hlt" ::: "memory")

#define isb()  asm volatile("" ::: "memory")
#define dmb(opt) asm volatile("mfence" ::: "memory")
#define dsb(opt) asm volatile("mfence" ::: "memory")
#define ish "ish"

/* A CR3 reload does not invalidate global entries, and kernel text and data are
 * mapped global on x86, so toggling CR4.PGE is the only way to flush everything.
 * Mirrors the kernel's own __native_flush_tlb_global(). */
static inline void local_flush_tlb_all(void)
{
    uint32_t cr4;
    asm volatile("movl %%cr4, %0" : "=r"(cr4));
    if (cr4 & (1ul << 7)) { /* CR4.PGE */
        asm volatile("movl %0, %%cr4" ::"r"(cr4 & ~(1ul << 7)) : "memory");
        asm volatile("movl %0, %%cr4" ::"r"(cr4) : "memory");
    } else {
        uint32_t cr3;
        asm volatile("movl %%cr3, %0" : "=r"(cr3));
        asm volatile("movl %0, %%cr3" ::"r"(cr3) : "memory");
    }
}

static inline void flush_tlb_all(void)
{
    local_flush_tlb_all();
}

/* 32-bit tlbi_vaddr - no ASID shift overflow */
static inline uint32_t tlbi_vaddr(uint32_t addr, uint32_t asid)
{
    (void)asid;
    return addr >> 12;
}

extern uint32_t kimage_voffset;
extern uint32_t linear_voffset;
extern uint32_t kernel_va;
extern uint32_t kernel_pa;
extern int32_t kernel_size;
extern int32_t page_shift;
extern int32_t page_size;
extern int32_t va_bits;
extern int32_t page_level;
extern uint32_t pgd_pa;
extern uint32_t pgd_va;

static inline uint32_t phys_to_virt(uint32_t phys)
{
    return phys + linear_voffset;
}

static inline uint32_t virt_to_phys(uint32_t virt)
{
    return virt - linear_voffset;
}

static inline uint32_t phys_to_kimg(uint32_t phys)
{
    return phys + kimage_voffset;
}

static inline uint32_t kimg_to_phys(uint32_t addr)
{
    return addr - kimage_voffset;
}

static inline int has_vmalloc_area(void)
{
    return kimage_voffset != linear_voffset;
}

static inline uint32_t kp_kimg_to_phys(uint32_t addr)
{
    return addr - kimage_voffset;
}

/* invlpg does invalidate global entries, so a per-page walk is correct here.
 * Bail out to a full flush for large ranges rather than loop over them. */
#define X86_TLB_SINGLE_PAGE_LIMIT 33

static inline void flush_tlb_kernel_range(uint32_t start, uint32_t end)
{
    if (end <= start) return;
    uint32_t first = start >> 12;
    uint32_t last = (end + 0xfff) >> 12;
    if (last - first > X86_TLB_SINGLE_PAGE_LIMIT) {
        local_flush_tlb_all();
        return;
    }
    for (uint32_t i = first; i < last; i++) asm volatile("invlpg (%0)" ::"r"(i << 12) : "memory");
}

static inline void flush_tlb_kernel_page(uint32_t addr)
{
    asm volatile("invlpg (%0)" :: "r"(addr) : "memory");
}

static inline int is_kimg_range(uint32_t addr)
{
    return addr >= kernel_va && addr < (kernel_va + kernel_size);
}

uint32_t *pgtable_entry(uint32_t pgd, uint32_t va);
uint32_t pgtable_phys(uint32_t pgd, uint32_t va);

static inline uint32_t *pgtable_entry_kernel(uint32_t va)
{
    return pgtable_entry(pgd_va, va);
}

static inline uint32_t pgtable_phys_kernel(uint32_t va)
{
    return pgtable_phys(pgd_va, va);
}

#endif /* _KP_PGTABLE_X86_32_H_ */
