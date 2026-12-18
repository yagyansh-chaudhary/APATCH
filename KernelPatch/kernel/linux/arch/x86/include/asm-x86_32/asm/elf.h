/* SPDX-License-Identifier: GPL-2.0-or-later */
/* x86_64 ELF relocation definitions for the KernelPatch payload (KPM loader).
 * Values from arch/x86/include/uapi/asm/elf.h. */
#ifndef __ASM_ELF_H
#define __ASM_ELF_H

#include <linux/elf.h>
#include <linux/elf-em.h>
#include <linux/errno.h>

#define R_X86_64_NONE 0         /* No reloc */
#define R_X86_64_64 1            /* Direct 64 bit  */
#define R_X86_64_PC32 2          /* PC relative 32 bit signed */
#define R_X86_64_GOT32 3         /* 32 bit GOT entry */
#define R_X86_64_PLT32 4         /* 32 bit PLT address */
#define R_X86_64_COPY 5          /* Copy symbol at runtime */
#define R_X86_64_GLOB_DAT 6      /* Create GOT entry */
#define R_X86_64_JUMP_SLOT 7     /* Create PLT entry */
#define R_X86_64_RELATIVE 8       /* Adjust by program base */
#define R_X86_64_GOTPCREL 9       /* 32 bit signed pc relative offset to GOT */
#define R_X86_64_32 10           /* Direct 32 bit zero extended */
#define R_X86_64_32S 11          /* Direct 32 bit sign extended */
#define R_X86_64_16 12           /* Direct 16 bit zero extended */
#define R_X86_64_PC16 13         /* 16 bit sign extended pc relative */
#define R_X86_64_8 14            /* Direct 8 bit sign extended  */
#define R_X86_64_PC8 15          /* 8 bit sign extended pc relative */
#define R_X86_64_PC64 24         /* Place relative 64-bit signed */
#define R_X86_64_GOTOFF64 25     /* 64 bit offset to GOT */
#define R_X86_64_GOTPC32 26      /* 32 bit signed pc relative offset to GOT */

/* TLS relocations - defined for completeness (not supported in KPM loader yet) */
#define R_X86_64_DTPMOD64 16     /* ID of module containing symbol */
#define R_X86_64_DTPOFF64 17     /* Offset in TLS block */
#define R_X86_64_TPOFF64 18      /* Offset in static TLS block */
#define R_X86_64_TLSGD 19        /* 32 bit TLS General Dynamic */
#define R_X86_64_TLSLD 20        /* 32 bit TLS Local Dynamic */
#define R_X86_64_TLSDESC 21      /* 32 bit TLS Descriptor */
#define R_X86_64_TPOFF32 22      /* 32 bit offset in static TLS block */

/* x86-64 relocations emitted by modern toolchains for KPM-style modules */
#define R_X86_64_PLT32_IS_PC32 1

/* 32-bit x86 (i386) relocations - for future i386 support */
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
#define R_386_32PLT      11
#define R_386_TLS_TPOFF  14      /* Offset in static TLS block */
#define R_386_TLS_DESC   15      /* TLS Descriptor */
#define R_386_TLSDESC    15      /* TLS Descriptor (alias) */

#endif
