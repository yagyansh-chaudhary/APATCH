/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef _KP_X86_RUNTIME_H_
#define _KP_X86_RUNTIME_H_

#include <preset.h>
#include <stdint.h>

struct patch_extra_item;

/* x86_64 bootstrap entry called from kpimg_x86_start after preset
 * validation; resolves kallsyms/printk/vsnprintf and the per-cpu current
 * offset from the preset. Returns 0 on success. */
int x86_runtime_start(setup_header_t *header, setup_preset_t *preset);
void x86_current_refresh(void);

/* full runtime init: x86_runtime_start + predata_init + symbol_init +
 * the patch() chain (hooks, supercall install); returns 0 on success */
int x86_patch_init(setup_header_t *header, setup_preset_t *preset);

#endif
