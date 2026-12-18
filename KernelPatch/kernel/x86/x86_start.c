/* SPDX-License-Identifier: GPL-2.0-or-later */

#include <preset.h>
#include <stdint.h>

#include "x86_runtime.h"

extern setup_header_t x86_header;
extern setup_preset_t x86_setup_preset;

#define X86_KP_MAGIC_U64 0x000038353131504bULL

static inline setup_header_t *x86_get_header(void)
{
    setup_header_t *header;
    __asm__("leaq x86_header(%%rip), %0" : "=r"(header));
    return header;
}

static inline setup_preset_t *x86_get_setup_preset(void)
{
    setup_preset_t *preset;
    __asm__("leaq x86_setup_preset(%%rip), %0" : "=r"(preset));
    return preset;
}

/* Byte-by-byte magic check to avoid alignment/endianness issues */
static inline int x86_check_magic(const char *magic)
{
    return magic[0] == 'K' && magic[1] == 'P' && 
           magic[2] == '1' && magic[3] == '1' && 
           magic[4] == '5' && magic[5] == '8';
}

/* The payload blob's .setup.header sits at a fixed offset from the blob
 * start (kpimg-x86.lds: .text/.data precede .setup.header).  Derive it from
 * the linker symbols instead of hard-coding a number, so a payload rebuild
 * that shifts the section can never silently desync the VA math. */
extern char _kp_blob_start[];

#define KP_X86_HEADER_OFF ((uintptr_t)&x86_header - (uintptr_t)_kp_blob_start)

typedef struct
{
    uint64_t offset;
    uint64_t info;
    int64_t addend;
} x86_rela_t;

extern char _kp_rela_start[];
extern char _kp_rela_end[];

#define X86_RELA_TYPE(info) ((uint32_t)(info))
#define X86_R_X86_64_RELATIVE 8

/* The payload is a static PIE linked at zero, but there is no dynamic loader
 * in the kernel. Apply its relative data relocations before touching any
 * static function/string pointer (including the exported symbol table).
 * This function itself uses only RIP-relative code and scalar table entries. */
static void x86_apply_relocations(void)
{
    uintptr_t base;
    __asm__("leaq _kp_blob_start(%%rip), %0" : "=r"(base));

    extern uint64_t x86_relocation_count;
    extern uint64_t x86_relocation_base;
    x86_relocation_base = base;
    const x86_rela_t *rela;
    const x86_rela_t *end;
    /* Do not let PIC route either bound through the GOT: a GOT entry for
     * _kp_rela_end is itself uninitialized until this loop has relocated it.
     * Reading it first makes the loop exit immediately and leaves every other
     * pointer (including the exported symbol records) at its link-time VA. */
    __asm__("leaq _kp_rela_start(%%rip), %0" : "=r"(rela));
    __asm__("leaq _kp_rela_end(%%rip), %0" : "=r"(end));
    for (; rela < end; rela++) {
        if (X86_RELA_TYPE(rela->info) == X86_R_X86_64_RELATIVE) {
            *(uintptr_t *)(base + rela->offset) = base + (uintptr_t)rela->addend;
            x86_relocation_count++;
        }
    }
}

/* Unconditional early visibility: resolves _printk from the raw flat offset
 * (va(flat) = header_va - setup_offset - KP_X86_HEADER_OFF + flat) so it
 * works before any runtime global is set. Every gate below reports itself
 * through this same printk. */
static void x86_early_printk(setup_header_t *header, setup_preset_t *preset, const char *msg)
{
    if (preset->kallsyms_lookup_name_offset <= 0)
        return;
    unsigned long (*kln)(const char *) =
        (unsigned long (*)(const char *))((uint64_t)header - (uint64_t)preset->setup_offset -
                                          KP_X86_HEADER_OFF + (uint64_t)preset->kallsyms_lookup_name_offset);
    void (*pk)(const char *, ...) = (void (*)(const char *, ...))kln("_printk");
    if (!pk)
        pk = (void (*)(const char *, ...))kln("printk");
    if (pk)
        pk("KP x86: %s\n", msg);
}

void kpimg_x86_start(void)
{
    x86_apply_relocations();

    setup_header_t *header = x86_get_header();
    setup_preset_t *preset = x86_get_setup_preset();

    /* FIRST action: make any execution of the payload visible, before any
     * validation gate can silently return. */
    x86_early_printk(header, preset, "entry reached (pre-validation)");

    if (!x86_check_magic(header->magic)) {
        x86_early_printk(header, preset, "bad magic");
        goto bad;
    }

    if (!(header->config_flags & CONFIG_FLAG_X86_64)) {
        x86_early_printk(header, preset, "config_flags missing X86_64");
        goto bad;
    }

    if (preset->setup_offset < 0) {
        x86_early_printk(header, preset, "setup_offset < 0");
        goto bad;
    }
    if (preset->kernel_size <= 0) {
        x86_early_printk(header, preset, "kernel_size <= 0");
        goto bad;
    }
    if (preset->start_offset < 0) {
        x86_early_printk(header, preset, "start_offset < 0");
        goto bad;
    }
    if (!preset->kallsyms_lookup_name_offset) {
        x86_early_printk(header, preset, "kallsyms_lookup_name_offset == 0");
        goto bad;
    }

    uint64_t root_key = *(const uint64_t *)preset->root_superkey;
    uint64_t superkey = *(const uint64_t *)preset->superkey;
    if (!root_key && !superkey) {
        x86_early_printk(header, preset, "no superkey");
        goto bad;
    }

    x86_early_printk(header, preset, "preset OK, entering runtime");

    /* Full runtime: kallsyms resolution, superkey/predata, symbol table,
     * then patch() installs the panic/rest_init/kernel_init hooks and the
     * supercall dispatch. Failures degrade (logged), never crash the boot:
     * the kernel continues either way. */
    x86_patch_init(header, preset);
    return;

bad:
    /* Bad preset: report it (via the early printk above) and let boot
     * continue. */
    return;
}
