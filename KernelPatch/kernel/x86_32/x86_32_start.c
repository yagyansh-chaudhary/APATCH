/* SPDX-License-Identifier: GPL-2.0-or-later */

#include <preset.h>
#include <stdint.h>
#include <predata.h>
#include <symbol.h>

#include "x86_32_runtime.h"

extern setup_header_t x86_32_header;
extern setup_preset_t x86_32_setup_preset;
extern char _kp_blob_start[];
extern void symbol_init(void);

static inline int x86_32_check_magic(const char *magic)
{
    return magic[0] == 'K' && magic[1] == 'P' && magic[2] == '1' && magic[3] == '1' && magic[4] == '5' &&
           magic[5] == '8';
}

void kpimg_x86_32_start(void)
{
    /* entry.S has already relocated every pointer used by this C code. */
    setup_header_t *header = &x86_32_header;
    setup_preset_t *preset = &x86_32_setup_preset;
    uintptr_t blob = (uintptr_t)_kp_blob_start;
    uintptr_t header_addr = (uintptr_t)header;

    if (header_addr < blob || !x86_32_check_magic(header->magic)) return;
    if (!(header->config_flags & CONFIG_FLAG_X86_32)) return;

    if (preset->setup_offset < 0 || preset->kpimg_size <= 0 || preset->extra_size < 0 ||
        preset->kernel_size <= 0 || preset->start_offset < 0 || preset->kallsyms_lookup_name_offset < 0)
        return;

    uintptr_t header_offset = header_addr - blob;
    if ((uint64_t)header_offset + sizeof(*header) + sizeof(*preset) > (uint64_t)preset->kpimg_size) return;

    uint32_t root_key = *(const uint32_t *)preset->root_superkey;
    uint32_t superkey = *(const uint32_t *)preset->superkey;
    if (!root_key && !superkey) return;

    if (x86_32_runtime_start(header, preset)) return;

    /* The exported records and patch_config must be live before the patch chain
       resolves kernel helpers or installs any hooks. */
    predata_init();
    symbol_init();
    x86_patch_init(header, preset);
}
