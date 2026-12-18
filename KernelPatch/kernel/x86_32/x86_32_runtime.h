/* SPDX-License-Identifier: GPL-2.0-or-later */

#ifndef _KP_X86_32_RUNTIME_H_
#define _KP_X86_32_RUNTIME_H_

#include <stdint.h>
#include <preset.h>

int x86_patch_init(setup_header_t *header, setup_preset_t *preset);
int x86_32_runtime_start(setup_header_t *header, setup_preset_t *preset);

#endif
