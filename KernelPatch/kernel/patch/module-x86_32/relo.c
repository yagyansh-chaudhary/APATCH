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

static u32 do_reloc(int reloc_type, void *place, u32 val)
{
    switch (reloc_type) {
    case R_386_32:
        return val;
    case R_386_PC32:
        return val - (u32)place;
    case R_386_GOT32:
    case R_386_PLT32:
        return val - (u32)place;
    default:
        logke("do_reloc: unknown relocation type %d\n", reloc_type);
        return 0;
    }
}

int apply_relocate(Elf32_Shdr *sechdrs, const char *strtab, unsigned int symindex, unsigned int relsec,
                   struct module *me)
{
    Elf32_Rel *rel = (void *)sechdrs[relsec].sh_addr;
    Elf32_Sym *sym;
    void *loc;
    u32 val;

    for (unsigned int i = 0; i < sechdrs[relsec].sh_size / sizeof(Elf32_Rel); i++) {
        sym = (Elf32_Sym *)sechdrs[symindex].sh_addr + ELF32_R_SYM(rel[i].r_info);
        loc = (void *)sechdrs[rel[i].r_info & 0xffff].sh_addr + rel[i].r_offset;
        val = sym->st_value;
        
        switch (ELF32_R_TYPE(rel[i].r_info)) {
        case R_386_32:
            *(u32 *)loc += do_reloc(R_386_32, loc, val);
            break;
        case R_386_PC32:
            *(s32 *)loc += do_reloc(R_386_PC32, loc, val);
            break;
        case R_386_GOT32:
        case R_386_PLT32:
            *(s32 *)loc += do_reloc(R_386_PLT32, loc, val);
            break;
        default:
            logke("unsupported REL relocation: %d\n", ELF32_R_TYPE(rel[i].r_info));
            return -ENOEXEC;
        }
    }
    return 0;
}

int apply_relocate_add(Elf32_Shdr *sechdrs, const char *strtab, unsigned int symindex, unsigned int relsec,
                       struct module *me)
{
    Elf32_Rela *rel = (void *)sechdrs[relsec].sh_addr;
    Elf32_Sym *sym;
    void *loc;
    u32 val;

    for (unsigned int i = 0; i < sechdrs[relsec].sh_size / sizeof(Elf32_Rela); i++) {
        sym = (Elf32_Sym *)sechdrs[symindex].sh_addr + ELF32_R_SYM(rel[i].r_info);
        loc = (void *)sechdrs[rel[i].r_info & 0xffff].sh_addr + rel[i].r_offset;
        val = sym->st_value + rel[i].r_addend;
        
        switch (ELF32_R_TYPE(rel[i].r_info)) {
        case R_386_32:
            *(u32 *)loc = do_reloc(R_386_32, loc, val);
            break;
        case R_386_PC32:
            *(s32 *)loc = do_reloc(R_386_PC32, loc, val);
            break;
        case R_386_GOT32:
        case R_386_PLT32:
            *(s32 *)loc = do_reloc(R_386_PLT32, loc, val);
            break;
        default:
            logke("unsupported RELA relocation: %d\n", ELF32_R_TYPE(rel[i].r_info));
            return -ENOEXEC;
        }
    }
    return 0;
}
