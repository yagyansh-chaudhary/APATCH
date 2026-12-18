/* SPDX-License-Identifier: GPL-2.0-or-later */

#ifndef _KP_TOOL_X86_32_H_
#define _KP_TOOL_X86_32_H_

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "patch.h"

typedef struct
{
    char *bzimage;
    size_t bzimage_size;
    size_t payload_start;
    size_t payload_size;

    char *elf;
    size_t elf_size;

    char *flat;
    size_t flat_size;
    uint64_t phys_base;
    uint64_t virt_base;

    char *suffix_payload;
    size_t suffix_payload_size;
} x86_32_bzimage_t;

bool is_x86_32_bzimage(const void *data, size_t size);
int load_x86_32_bzimage(const char *path, x86_32_bzimage_t *image);
int write_x86_32_bzimage(x86_32_bzimage_t *image, const char *path);
int sync_x86_32_flat_to_elf(x86_32_bzimage_t *image);
int inject_x86_32_kpimg(x86_32_bzimage_t *image, void *kpimg, size_t kpimg_size);
int inject_x86_32_kpimg_with_extra(x86_32_bzimage_t *image, void *kpimg, size_t kpimg_size,
                                   extra_config_t *extra_configs, int extra_config_num);
int remove_x86_32_kpimg(x86_32_bzimage_t *image);
int print_x86_32_bzimage_patch_info(const char *path);
void free_x86_32_bzimage(x86_32_bzimage_t *image);

#endif
