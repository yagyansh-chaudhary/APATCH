/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * Copyright (C) 2023 bmax121. All Rights Reserved.
 * x86_32 variant of relo.c - x86_32 ELF relocations
 */

#include <linux/printk.h>
#include <linux/elf.h>
#include <uapi/linux/elf.h>
#include <asm/elf.h>
#include <kpmalloc.h>
#include <linux/err.h>
#include <log.h>

#define I386_RELOCATION_WIDTH sizeof(u32)

static int relocation_context(Elf32_Shdr *sechdrs, unsigned int symindex, unsigned int relsec,
                              unsigned int reltype, unsigned int entry_size, Elf32_Shdr **target,
                              Elf32_Sym **symtab, unsigned int *symcount)
{
    /* setup_load_info/apply_relocations validate all section indices. The
     * symbol table's original sh_entsize was checked before layout reused it
     * as the allocated-section offset. */
    Elf32_Shdr *rel = &sechdrs[relsec];
    Elf32_Shdr *sym = &sechdrs[symindex];

    if (rel->sh_type != reltype || rel->sh_link != symindex || sym->sh_type != SHT_SYMTAB ||
        !rel->sh_info || rel->sh_entsize != entry_size || rel->sh_size % entry_size ||
        sym->sh_size % sizeof(Elf32_Sym)) {
        logke("invalid i386 relocation section: relsec %u symsec %u\n", relsec, symindex);
        return -ENOEXEC;
    }

    *target = &sechdrs[rel->sh_info];
    if (!((*target)->sh_flags & SHF_ALLOC)) {
        logke("i386 relocation target is not allocated: relsec %u target %u\n", relsec, rel->sh_info);
        return -ENOEXEC;
    }

    *symtab = (Elf32_Sym *)(uintptr_t)sym->sh_addr;
    *symcount = sym->sh_size / sizeof(Elf32_Sym);
    if (!*symtab || !*symcount || !rel->sh_addr) {
        logke("empty i386 relocation or symbol table: relsec %u\n", relsec);
        return -ENOEXEC;
    }
    return 0;
}

static int write_abs32(void *place, u32 symbol, s64 addend)
{
    s64 value = (s64)(u64)symbol + addend;

    if (value < 0 || (u64)value > 0xffffffffULL) return -ERANGE;
    *(u32 *)place = (u32)value;
    return 0;
}

static int write_pc32(void *place, u32 symbol, s64 addend)
{
    s64 value = (s64)(u64)symbol + addend - (s64)(u64)(uintptr_t)place;

    if (value < -0x80000000LL || value > 0x7fffffffLL) return -ERANGE;
    *(u32 *)place = (u32)(s32)value;
    return 0;
}

static int apply_one(void *loc, u32 symbol, s64 addend, unsigned int type)
{
    switch (type) {
    case R_386_32:
        return write_abs32(loc, symbol, addend);
    case R_386_PC32:
    case R_386_PLT32:
        /* Non-PIC KPMs have no PLT. Resolve a direct PLT32 relocation to S;
         * out-of-range external calls must use an absolute indirect call. */
        return write_pc32(loc, symbol, addend);
    case R_386_GOT32:
#ifdef R_386_GOTOFF32
    case R_386_GOTOFF32:
#endif
#ifdef R_386_GOTPC
    case R_386_GOTPC:
#endif
        logke("unsupported i386 GOT relocation: %u; compile with -fno-pic -fno-pie\n", type);
        return -ENOEXEC;
    default:
        /* This includes every TLS relocation. The KPM loader does not create
         * thread-local storage or TLS descriptors. */
        logke("unsupported i386 relocation: %u\n", type);
        return -ENOEXEC;
    }
}

int apply_relocate(Elf32_Shdr *sechdrs, const char *strtab, unsigned int symindex, unsigned int relsec,
                   struct module *me)
{
    Elf32_Rel *rel;
    Elf32_Shdr *target;
    Elf32_Sym *symtab;
    unsigned int symcount;
    int rc;

    (void)strtab;
    (void)me;

    rc = relocation_context(sechdrs, symindex, relsec, SHT_REL, sizeof(Elf32_Rel), &target, &symtab, &symcount);
    if (rc) return rc;
    rel = (Elf32_Rel *)(uintptr_t)sechdrs[relsec].sh_addr;

    for (unsigned int i = 0; i < sechdrs[relsec].sh_size / sizeof(Elf32_Rel); i++) {
        unsigned int symindex_i = ELF32_R_SYM(rel[i].r_info);
        unsigned int type = ELF32_R_TYPE(rel[i].r_info);
        void *loc;
        s64 addend;

        if (symindex_i >= symcount) {
            logke("invalid symbol index %u in REL section %u entry %u\n", symindex_i, relsec, i);
            return -ENOEXEC;
        }
        if (type == R_386_NONE) continue;

        if (rel[i].r_offset > target->sh_size || target->sh_size - rel[i].r_offset < I386_RELOCATION_WIDTH) {
            logke("REL target offset out of range: section %u entry %u offset %x size %x\n", relsec, i,
                  rel[i].r_offset, target->sh_size);
            return -ENOEXEC;
        }

        loc = (void *)(uintptr_t)(target->sh_addr + rel[i].r_offset);
        /* The in-place REL addend is a two's-complement word. Sign extension
         * is required for the usual PC32 -4 and negative section offsets. */
        addend = (s64)(s32) * (u32 *)loc;
        rc = apply_one(loc, symtab[symindex_i].st_value, addend, type);
        if (rc) {
            logke("REL relocation failed: section %u entry %u type %u error %d\n", relsec, i, type, rc);
            return rc;
        }
    }
    return 0;
}

int apply_relocate_add(Elf32_Shdr *sechdrs, const char *strtab, unsigned int symindex, unsigned int relsec,
                       struct module *me)
{
    Elf32_Rela *rel;
    Elf32_Shdr *target;
    Elf32_Sym *symtab;
    unsigned int symcount;
    int rc;

    (void)strtab;
    (void)me;

    rc = relocation_context(sechdrs, symindex, relsec, SHT_RELA, sizeof(Elf32_Rela), &target, &symtab, &symcount);
    if (rc) return rc;
    rel = (Elf32_Rela *)(uintptr_t)sechdrs[relsec].sh_addr;

    for (unsigned int i = 0; i < sechdrs[relsec].sh_size / sizeof(Elf32_Rela); i++) {
        unsigned int symindex_i = ELF32_R_SYM(rel[i].r_info);
        unsigned int type = ELF32_R_TYPE(rel[i].r_info);
        void *loc;

        if (symindex_i >= symcount) {
            logke("invalid symbol index %u in RELA section %u entry %u\n", symindex_i, relsec, i);
            return -ENOEXEC;
        }
        if (type == R_386_NONE) continue;

        if (rel[i].r_offset > target->sh_size || target->sh_size - rel[i].r_offset < I386_RELOCATION_WIDTH) {
            logke("RELA target offset out of range: section %u entry %u offset %x size %x\n", relsec, i,
                  rel[i].r_offset, target->sh_size);
            return -ENOEXEC;
        }

        loc = (void *)(uintptr_t)(target->sh_addr + rel[i].r_offset);
        rc = apply_one(loc, symtab[symindex_i].st_value, (s64)rel[i].r_addend, type);
        if (rc) {
            logke("RELA relocation failed: section %u entry %u type %u error %d\n", relsec, i, type, rc);
            return rc;
        }
    }
    return 0;
}
