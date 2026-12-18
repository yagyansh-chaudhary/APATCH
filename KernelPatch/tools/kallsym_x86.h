/* SPDX-License-Identifier: GPL-2.0-or-later */
/* 32-bit x86 (i386) ELF relocation definitions for kallsyms analysis */
#ifndef _KP_KALLSYM_X86_H_
#define _KP_KALLSYM_X86_H_

#define R_386_NONE       0       /* No reloc */
#define R_386_32         1       /* Direct 32 bit */
#define R_386_PC32       2       /* PC relative 32 bit */
#define R_386_GOT32      3       /* 32 bit GOT entry */
#define R_386_PLT32      4       /* 32 bit PLT address */
#define R_386_COPY       5       /* Copy symbol at runtime */
#define R_386_GLOB_DAT   6       /* Create GOT entry */
#define R_386_JUMP_SLOT  7       /* Create PLT entry */
#define R_386_RELATIVE   8       /* Adjust by program base */
#define R_386_GOTOFF32   9       /* 32 bit offset to GOT */
#define R_386_GOTPC      10      /* 32 bit PC relative offset to GOT */

#endif
