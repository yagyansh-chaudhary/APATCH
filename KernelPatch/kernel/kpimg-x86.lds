/* SPDX-License-Identifier: GPL-2.0-or-later */

OUTPUT_FORMAT("elf64-x86-64", "elf64-x86-64", "elf64-x86-64")
OUTPUT_ARCH(i386:x86-64)
ENTRY(kpimg_x86_entry)

SECTIONS
{
    . = 0x0;
    _kp_blob_start = .;
    _kp_start = .;
    _kp_text_start = .;

    /* The injector calls blob+0, so the entry stub must remain first. */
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

    /* All dynamic relocation input sections belong to the runtime range.
       In particular, do not leave .rela.kp.symbol as an orphan: symbol_init()
       depends on those exported records being rebased before use. */
    . = ALIGN(0x10);
    _kp_data_start = .;
    .rela.dyn : {
        _kp_rela_start = .;
        *(.rela.dyn)
        *(.rela.*)
        _kp_rela_end = .;
    }

    .dynamic : { *(.dynamic) }
    .got : { *(.got) *(.got.plt) }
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

    /* Persistent on-disk layout: 64-byte header immediately followed by the
       setup preset. Keep this after code/data and before the runtime BSS. */
    . = ALIGN(0x40);
    .setup.header : { *(.setup.header) }
    . = ALIGN(0x40);
    .setup.preset : { *(.setup.preset) }

    . = ALIGN(0x20);
    .bss : {
        *(.bss)
        *(.bss.*)
        *(COMMON)
    }
    . = ALIGN(0x20);
    _kp_data_end = .;
    _kp_end = .;

    /DISCARD/ : {
        *(.note.GNU-stack)
        *(.note.gnu.property)
        *(.comment)
    }
}
