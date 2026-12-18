/* SPDX-License-Identifier: GPL-2.0-or-later */

#ifndef _KP_TOOL_X86_64_H_
#define _KP_TOOL_X86_64_H_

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
    /* Original (unpatched) values, captured at load time.  write_x86_bzimage()
       keeps the output FILE within the original image's geometry (same total
       size, so hosts that validate the bzImage file size -- e.g. WSL 3.x HCS
       -- accept the repack), but the setup-header fields that describe the
       payload are rewritten to the true values of the new stream/image:
       payload_length = actual compressed stream length, init_size/syssize
       recomputed for the new decompressed image. */
    size_t orig_payload_size;
    uint32_t orig_init_size;
    uint32_t orig_syssize;
    /* Set by geometry-restoring unpatch paths: the original vendor
       reservation is already proven for the restored image. */
    bool restore_init_size;
    /* Actual compressed stream length captured at load time. Unlike
       orig_payload_size (the writable slot), this is never changed by
       unpatch geometry restoration. */
    size_t orig_stream_size;
    /* Actual length of the compressed stream produced by the last repack
       (before zero-padding to the slot).  Written to payload_length. */
    size_t stream_size;

    char *elf;
    size_t elf_size;
    /* Decompressed size captured at load time; used to locate the linked
       input_len/output_len pair in the protected-mode suffix. */
    size_t orig_elf_size;

    char *flat;
    size_t flat_size;
    uint64_t phys_base;
    uint64_t virt_base;

    char *suffix_payload;
    size_t suffix_payload_size;
} x86_bzimage_t;

bool is_x86_bzimage(const void *data, size_t size);
int load_x86_bzimage(const char *path, x86_bzimage_t *image);
int write_x86_bzimage(x86_bzimage_t *image, const char *path);
int sync_x86_flat_to_elf(x86_bzimage_t *image);
int inject_x86_kpimg(x86_bzimage_t *image, void *kpimg, size_t kpimg_size);
int remove_x86_kpimg(x86_bzimage_t *image);
int print_x86_bzimage_patch_info(const char *path);
void free_x86_bzimage(x86_bzimage_t *image);

/* Extended version of inject_x86_kpimg that supports embedding extra items
   (KPMs, shell scripts, etc.) after the main kpimg payload. */
int inject_x86_kpimg_with_extra(x86_bzimage_t *image, void *kpimg, size_t kpimg_size,
                                extra_config_t *extra_configs, int extra_config_num);

#endif
