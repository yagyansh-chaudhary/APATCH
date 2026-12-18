/* SPDX-License-Identifier: GPL-2.0-or-later */

OUTPUT_FORMAT("elf64-aarch64", "elf64-aarch64", "elf64-aarch64")
OUTPUT_ARCH(aarch64)
ENTRY(kpimg_entry)
SECTIONS
{
    . = 0x0;
    .text : {
        *(.entry.text)
        *(.text)
        *(.text.*)
        *(.rodata)
        *(.rodata.*)
    }
    .data : {
        *(.data)
        *(.data.*)
        *(.kp.symbol)
    }
    .bss : {
        *(.bss)
        *(.bss.*)
        *(COMMON)
    }
    /DISCARD/ : {
        *(.note.GNU-stack)
        *(.note.gnu.property)
        *(.comment)
    }
}
