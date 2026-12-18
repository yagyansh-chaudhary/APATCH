/* SPDX-License-Identifier: GPL-2.0-or-later */

OUTPUT_FORMAT("elf32-i386", "elf32-i386", "elf32-i386")
OUTPUT_ARCH(i386)
ENTRY(kpimg_x86_32_entry)

SECTIONS
{
    . = 0x0;
    _kp_blob_start = .;
    _kp_start = .;
    _kp_text_start = .;

    /* The injector enters at blob+0. Keep the assembly relocator first. */
    .text : {
        *(.entry.text)
        *(.text)
        *(.text.*)
        *(.rodata)
        *(.rodata.*)
        *(.transit0.text)
        *(.transit4.text)
        *(.transit8.text)
        *(.transit12.text)
        *(.fp_transit.text)
    }
    _kp_text_end = .;

    /* Every dynamic relocation input section must be inside the range walked
       by entry.S, including relocations for .kp.symbol and the GOT. */
    . = ALIGN(0x10);
    _kp_data_start = .;
    .rel.dyn : {
        _kp_rel_start = .;
        *(.rel.dyn)
        *(.rel.*)
        _kp_rel_end = .;
    }

    .dynamic : { *(.dynamic) }
    .got : { *(.got) *(.got.plt) *(.igot.plt) }
    .data : {
        *(.data)
        *(.data.*)
    }

    . = ALIGN(0x10);
    .kp.symbol : {
        _kp_symbol_start = .;
        *(.kp.symbol)
        _kp_symbol_end = .;
    }

    /* The injector locates this persistent header/preset pair in the raw blob. */
    . = ALIGN(0x40);
    .setup.header : { *(.setup.header) }
    . = ALIGN(0x40);
    .setup.preset : { *(.setup.preset) }

    /* objcopy is instructed to materialize NOBITS as zero bytes in kpimg-x86_32;
       _kp_end must therefore be the exact end of the raw injected allocation. */
    . = ALIGN(0x20);
    .bss : {
        *(.bss)
        *(.bss.*)
        *(COMMON)
        . = ALIGN(0x20);
    }
    _kp_data_end = .;
    _kp_end = .;

    /DISCARD/ : {
        *(.eh_frame)
        *(.eh_frame.*)
        *(.note.GNU-stack)
        *(.note.gnu.property)
        *(.comment)
    }
}
