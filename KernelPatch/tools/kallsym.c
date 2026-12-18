#define R_386_32 1
#define R_386_PC32 2
/* SPDX-License-Identifier: GPL-2.0-or-later */
/* 
 * Copyright (C) 2023 bmax121. All Rights Reserved.
 */

#define _GNU_SOURCE
#define __USE_GNU

#include "kallsym_x86.h"
#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <inttypes.h>

#include "bootimg.h"
#include "kallsym.h"
#include "order.h"
#include "insn.h"
#include "common.h"
#include "preset.h"

#define IKCFG_ST "IKCFG_ST"
#define IKCFG_ED "IKCFG_ED"
#include "zlib.h"

int find_ikconfig_blob(char *img, int32_t imglen, size_t *start, size_t *size)
{
    char *pos_start = memmem(img, imglen, IKCFG_ST, strlen(IKCFG_ST));
    if (!pos_start) return 1;

    size_t kcfg_start = pos_start - img + strlen(IKCFG_ST);
    char *pos_end = memmem(img + kcfg_start, imglen - kcfg_start, IKCFG_ED, strlen(IKCFG_ED));
    if (!pos_end) return 2;

    while (kcfg_start < (size_t)imglen && (img[kcfg_start] == '\0' || img[kcfg_start] == '\n')) {
        kcfg_start++;
    }

    size_t kcfg_bytes = pos_end - (img + kcfg_start);
    if (!kcfg_bytes) return 3;

    *start = kcfg_start;
    *size = kcfg_bytes;
    return 0;
}

int find_linux_banner(kallsym_t *info, char *img, int32_t imglen, void *opt)
{
    /*
	// todo: linux_proc_banner
  const char linux_banner[] =
        "Linux version " UTS_RELEASE " (" LINUX_COMPILE_BY "@"
        LINUX_COMPILE_HOST ") (" LINUX_COMPILER ") " UTS_VERSION "\n";
  Linux version 4.9.270-g862f51bac900-ab7613625 (android-build@abfarm-east4-101)
  (Android (7284624, based on r416183b) clang version 12.0.5
  (https://android.googlesource.com/toolchain/llvm-project
  c935d99d7cf2016289302412d708641d52d2f7ee)) #0 SMP PREEMPT Thu Aug 5 07:04:42
  UTC 2021
  */
    int32_t *kver = (int32_t *)opt;
    char linux_banner_prefix[] = "Linux version ";
    size_t prefix_len = strlen(linux_banner_prefix);

    char *imgend = img + imglen;
    char *banner = (char *)img;
    info->banner_num = 0;
    while ((banner = (char *)memmem(banner + 1, imgend - banner - 1, linux_banner_prefix, prefix_len)) != NULL) {
        if (isdigit(*(banner + prefix_len)) && *(banner + prefix_len + 1) == '.') {
            info->linux_banner_offset[info->banner_num++] = (int32_t)(banner - img);
            if (!kver){
                tools_logi("linux_banner %d: %s", info->banner_num, banner);
                tools_logi("linux_banner offset: 0x%lx\n", banner - img);
            }
        }
    }
    banner = img + info->linux_banner_offset[info->banner_num - 1];

    char *uts_release_start = banner + prefix_len;
    char *space = strchr(banner + prefix_len, ' ');

    char *dot = NULL;

    // VERSION
    info->version.major = (uint8_t)strtoul(uts_release_start, &dot, 10);
    // PATCHLEVEL
    info->version.minor = (uint8_t)strtoul(dot + 1, &dot, 10);
    // SUBLEVEL
    int32_t patch = (int32_t)strtoul(dot + 1, &dot, 10);
    info->version.patch = patch <= 256 ? patch : 255;
    if (kver) *kver = (info->version.major << 16) + (info->version.minor << 8) + info->version.patch;

    if(!kver)tools_logi("kernel version major: %d, minor: %d, patch: %d\n", info->version.major, info->version.minor,
               info->version.patch);
    return 0;
}


static int dump_kernel_config(kallsym_t *info, char *img, int32_t imglen)
{
    // todo:
    /*
  kernel configuration
  when CONFIG_IKCONFIG is enabled
  archived in GZip format between the magic string 'IKCFG_ST' and 'IKCFG_ED' in
  the built kernel.
  */
    tools_logw("not implemented\n");
    return 0;
}

static int find_token_table(kallsym_t *info, char *img, int32_t imglen, void *opt)
{
    char nums_syms[20] = { '\0' };
    for (int32_t i = 0; i < 10; i++)
        nums_syms[i * 2] = '0' + i;

    // We just check first 10 letters, not all letters are guaranteed to appear,
    // In fact, the previous numbers may not always appear too.
    char letters_syms[20] = { '\0' };
    for (int32_t i = 0; i < 10; i++)
        letters_syms[i * 2] = 'a' + i;

    char *pos = img;
    char *num_start = NULL;
    char *imgend = img + imglen;
    for (; pos < imgend; pos = num_start + 1) {
        num_start = (char *)memmem(pos, imgend - pos, nums_syms, sizeof(nums_syms));
        if (!num_start) {
            tools_loge("find token_table error\n");
            return -1;
        }
        char *num_end = num_start + sizeof(nums_syms);
        if (!*num_end || !*(num_end + 1)) continue;

        char *letter = num_end;
        for (int32_t i = 0; letter < imgend && i < 'a' - '9' - 1; letter++) {
            if (!*letter) i++;
        }
        if (letter != (char *)memmem(letter, sizeof(letters_syms), letters_syms, sizeof(letters_syms))) continue;
        break;
    }

    // backward to start
    pos = num_start;
    for (int32_t i = 0; pos > img && i < '0' + 1; pos--) {
        if (!*pos) i++;
    }
    int32_t offset = pos + 2 - img;

    // align
    offset = align_ceil(offset, 4);

    info->kallsyms_token_table_offset = offset;

    tools_logi("kallsyms_token_table offset: 0x%08x\n", offset);

    // rebuild token_table
    pos = img + info->kallsyms_token_table_offset;
    for (int32_t i = 0; i < KSYM_TOKEN_NUMS; i++) {
        info->kallsyms_token_table[i] = pos;
        while (*(pos++)) {
        };
    }
    // tools_logi("token table: ");
    // for (int32_t i = 0; i < KSYM_TOKEN_NUMS; i++) {
    //   printf("%s ", info->kallsyms_token_table[i]);
    // }
    // printf("\n");
    return 0;
}

static int find_token_index(kallsym_t *info, char *img, int32_t imglen, void *opt)
{
    uint16_t le_index[KSYM_TOKEN_NUMS] = { 0 };
    uint16_t be_index[KSYM_TOKEN_NUMS] = { 0 };

    int32_t start = info->kallsyms_token_table_offset;
    int32_t offset = start;

    // build kallsyms_token_index according to kallsyms_token_table
    for (int32_t i = 0; i < KSYM_TOKEN_NUMS; i++) {
        uint16_t token_index = offset - start;
        le_index[i] = u16le(token_index);
        be_index[i] = u16be(token_index);
        while (img[offset++]) {
        };
    }
    // find kallsyms_token_index
    char *lepos = (char *)memmem(img, imglen, le_index, sizeof(le_index));
    char *bepos = (char *)memmem(img, imglen, be_index, sizeof(be_index));

    if (!lepos && !bepos) {
        tools_loge("kallsyms_token_index error\n");
        return -1;
    }
    tools_logi("endian: %s\n", lepos ? "little" : "big");

    char *pos = lepos ? lepos : bepos;
    info->is_be = lepos ? 0 : 1;

    info->kallsyms_token_index_offset = pos - img;

    tools_logi("kallsyms_token_index offset: 0x%08x\n", info->kallsyms_token_index_offset);
    return 0;
}

static int get_markers_elem_size(kallsym_t *info)
{
    if (info->kallsyms_markers_elem_size) return info->kallsyms_markers_elem_size;

    int32_t elem_size = info->asm_long_size;
    if (info->version.major < 4 || (info->version.major == 4 && info->version.minor < 20))
        elem_size = info->asm_PTR_size;

    return elem_size;
}

static int get_num_syms_elem_size(kallsym_t *info)
{
    // the same as kallsyms_markers
    int32_t elem_size = info->asm_long_size;
    if (info->version.major < 4 || (info->version.major == 4 && info->version.minor < 20))
        elem_size = info->asm_PTR_size;
    return elem_size;
}

static inline int get_addresses_elem_size(kallsym_t *info)
{
    return info->asm_PTR_size;
}

static inline int get_offsets_elem_size(kallsym_t *info)
{
    return info->asm_long_size;
}

static int32_t decode_relative_symbol_offset(kallsym_t *info, const char *entry, int32_t index)
{
    int32_t raw = (int32_t)int_unpack((void *)entry, get_offsets_elem_size(info), info->is_be);

    if (info->arch == X86_64 && info->x86_offsets_indexed) {
        /* Self-relative entries (kernel 6.1+ layout):
         *   entry[k] = addr[k] - (kallsyms_offsets_va + 4 * k)
         * so flat = entry + 4 * index + kallsyms_offsets_flat.
         * The percpu encoding (-1 - off) is not used in this layout. */
        return (int32_t)((uint32_t)raw + 4u * (uint32_t)index +
                         (uint32_t)info->kallsyms_offsets_offset);
    }

    if (info->arch == X86_64 && info->x86_offsets_bias) {
        /* after-tokens layout: every entry (including negative ones) decodes as
         * flat = entry + bias (mod 2^32). */
        return (int32_t)((uint32_t)raw + (uint32_t)info->x86_offsets_bias);
    }

    if (info->arch == X86_64 && info->has_absolute_percpu) {
        if (raw >= 0) return raw;
        return -1 - raw;
    }

    return (uint32_t)raw;
}

static int try_find_arm64_relo_table(kallsym_t *info, char *img, int32_t imglen)
{
    if (!info->try_relo) return 0;

    uint64_t min_va = ELF64_KERNEL_MIN_VA;
    uint64_t max_va = ELF64_KERNEL_MAX_VA;
    uint64_t kernel_va = max_va;
    int32_t cand = 0;
    int rela_num = 0;
    while (cand < imglen - 24) {
        uint64_t r_offset = uint_unpack(img + cand, 8, info->is_be);
        uint64_t r_info = uint_unpack(img + cand + 8, 8, info->is_be);
        uint64_t r_addend = uint_unpack(img + cand + 16, 8, info->is_be);
        uint32_t r_type = r_info & 0xffffffff;
        if ((r_offset & 0xffff000000000000) == 0xffff000000000000 && (r_type == 0x101 || r_type == 0x403)) {
            if (!(r_addend & 0xfff) && r_addend >= min_va && r_addend < kernel_va) kernel_va = r_addend;
            cand += 24;
            rela_num++;
        } else if (rela_num && !r_offset && !r_info && !r_addend) {
            cand += 24;
            rela_num++;
        } else {
            if (rela_num >= ARM64_RELO_MIN_NUM) break;
            cand += 8;
            rela_num = 0;
            kernel_va = max_va;
        }
    }

    if (info->kernel_base) {
        tools_logi("arm64 relocation kernel_va: 0x%" PRIx64 ", try: %" PRIx64 "\n", kernel_va, info->kernel_base);
        kernel_va = info->kernel_base;
    } else {
        info->kernel_base = kernel_va;
        tools_logi("arm64 relocation kernel_va: 0x%" PRIx64 "\n", kernel_va);
    }

    int32_t cand_start = cand - 24 * rela_num;
    int32_t cand_end = cand - 24;
    while (1) {
        if (*(uint64_t *)(img + cand_end) && *(uint64_t *)(img + cand_end + 8) && *(uint64_t *)(img + cand_end + 16))
            break;
        cand_end -= 24;
    }
    cand_end += 24;

    rela_num = (cand_end - cand_start) / 24;
    if (rela_num < ARM64_RELO_MIN_NUM) {
        tools_logw("can't find arm64 relocation table\n");
        return 0;
    }

    tools_logi("arm64 relocation table range: [0x%08x, 0x%08x), count: 0x%08x\n", cand_start, cand_end, rela_num);

    // apply relocations
    int32_t max_offset = imglen - 8;
    int32_t apply_num = 0;
    for (cand = cand_start; cand < cand_end; cand += 24) {
        uint64_t r_offset = uint_unpack(img + cand, 8, info->is_be);
        uint64_t r_info = uint_unpack(img + cand + 8, 8, info->is_be);
        uint64_t r_addend = uint_unpack(img + cand + 16, 8, info->is_be);
        if (!r_offset && !r_info && !r_addend) continue;
        if (r_offset <= kernel_va || r_offset >= max_va - imglen) {
            // tools_logw("warn ignore arm64 relocation r_offset: 0x%08lx at 0x%08x\n", r_offset, cand);
            continue;
        }

        int32_t offset = r_offset - kernel_va;
        if (offset < 0 || offset >= max_offset) {
            /*
             * Some vendor kernels (e.g. 5.4 qgki) carry a relocation whose target lies
             * just past the loaded image (init/bss tail). Skipping it and continuing lets
             * later relocations overwrite the kallsyms_offsets table with pointer values,
             * which corrupts the monotonic offset sequence and truncates symbol resolution
             * (memblock_phys_alloc_try_nid & co then cannot be found). Abort so the caller
             * retries with a pristine image, as before 47a5014.
             */
            info->try_relo = 0;
            return -1;
        }

        uint32_t r_type = r_info & 0xffffffff;
        if (r_type == 0x101) {
            r_addend += kernel_va;
        }

        uint64_t value = uint_unpack(img + offset, 8, info->is_be);
        if (value == r_addend) continue;
        *(uint64_t *)(img + offset) = value + r_addend;
        apply_num++;
    }
    if (apply_num) apply_num--;
    tools_logi("apply 0x%08x relocation entries\n", apply_num);

    if (apply_num) info->relo_applied = 1;

#if 0
#include <stdio.h>
    FILE *frelo = fopen("./kernel.relo", "wb+");
    int w_len = fwrite(img, 1, imglen, frelo);
    tools_logi("===== write relo kernel image: %d ====\n", w_len);
    fclose(frelo);
#endif

    return 0;
}

static int find_approx_addresses(kallsym_t *info, char *img, int32_t imglen)
{
    int32_t sym_num = 0;
    int32_t elem_size = info->asm_PTR_size;
    uint64_t prev_offset = 0;
    int32_t cand = 0;

    for (; cand < imglen - KSYM_MIN_NEQ_SYMS * elem_size; cand += elem_size) {
        uint64_t address = uint_unpack(img + cand, elem_size, info->is_be);
        if (!sym_num) { // first address
            if (address & 0xff) continue;
            /* 32-bit x86 kernels map at 0xc0000000 (PAGE_OFFSET), not the
               0xff800000 range this check expects (that top-byte pattern is
               arm32's). Accept any 0x80000000+ kernel mapping for elem_size 4. */
            if (elem_size == 4 && (info->arch == X86 || (address & 0xff800000) != 0xff800000) &&
                (address & 0x80000000) != 0x80000000)
                continue;
            if (elem_size == 8 && (address & 0xffff000000000000) != 0xffff000000000000) continue;
            prev_offset = address;
            sym_num++;
            continue;
        }
        if (address >= prev_offset) {
            prev_offset = address;
            if (sym_num++ >= KSYM_MIN_NEQ_SYMS) break;
        } else {
            prev_offset = 0;
            sym_num = 0;
        }
    }
    if (sym_num < KSYM_MIN_NEQ_SYMS) {
        tools_loge("find approximate kallsyms_addresses error\n");
        return -1;
    }

    cand -= KSYM_MIN_NEQ_SYMS * elem_size;
    int32_t approx_offset = cand;
    info->_approx_addresses_or_offsets_offset = approx_offset;

    // approximate kallsyms_addresses end
    prev_offset = 0;
    for (; cand < imglen; cand += elem_size) {
        uint64_t offset = uint_unpack(img + cand, elem_size, info->is_be);
        if (offset < prev_offset) break;
        prev_offset = offset;
    }
    // end is not include
    info->_approx_addresses_or_offsets_end = cand;
    info->has_relative_base = 0;
    int32_t approx_num_syms = (cand - approx_offset) / elem_size;
    info->_approx_addresses_or_offsets_num = approx_num_syms;
    tools_logi("approximate kallsyms_addresses range: [0x%08x, 0x%08x) "
               "count: 0x%08x\n",
               approx_offset, cand, approx_num_syms);

    //
    if (info->relo_applied) {
        tools_logw("mismatch relo applied, subsequent operations may be undefined\n");
    }

    return 0;
}

static int find_approx_offsets(kallsym_t *info, char *img, int32_t imglen)
{
    int32_t sym_num = 0;
    int32_t elem_size = info->asm_long_size;
    int32_t prev_raw = 0;
    int32_t cand = 0;
    int32_t MAX_ZERO_OFFSET_NUM = 10;
    int32_t zero_offset_num = 0;
    /* x86_64 kallsyms_offsets entries are signed 32-bit offsets relative to
     * kallsyms_relative_base. Percpu symbols use the "-1 - offset" encoding
     * (negative raw values) and sit at the start of the table; regular
     * symbols are non-negative and monotonically increasing. Scan for a
     * run of increasing non-negative values, tolerating leading negatives. */
    for (; cand < imglen - KSYM_MIN_NEQ_SYMS * elem_size; cand += elem_size) {
        int32_t raw = (int32_t)int_unpack(img + cand, elem_size, info->is_be);
        if (!sym_num) {
            if (raw <= 0) continue; /* skip zeros and percpu negatives */
            prev_raw = raw;
            sym_num++;
            continue;
        }
        if (raw == prev_raw) {
            continue;
        } else if (raw > prev_raw && raw > 0) {
            prev_raw = raw;
            if (sym_num++ >= KSYM_MIN_NEQ_SYMS) break;
        } else {
            prev_raw = 0;
            sym_num = 0;
        }
    }
    if (sym_num < KSYM_MIN_NEQ_SYMS) {
        tools_logw("find approximate kallsyms_offsets error\n");
        return -1;
    }
    cand -= KSYM_MIN_NEQ_SYMS * elem_size;
    for (;; cand -= elem_size)
        if ((int32_t)int_unpack(img + cand, elem_size, info->is_be) > 0) break;
    for (;; cand -= elem_size) {
        if ((int32_t)int_unpack(img + cand, elem_size, info->is_be) != 0) break;
        if (zero_offset_num++ >= MAX_ZERO_OFFSET_NUM) break;
    }
    cand += elem_size;
    int32_t approx_offset = cand;
    info->_approx_addresses_or_offsets_offset = approx_offset;

    // approximate kallsyms_offsets end
    prev_raw = 0;
    for (; cand < imglen; cand += elem_size) {
        int32_t raw = (int32_t)int_unpack(img + cand, elem_size, info->is_be);
        if (raw < prev_raw || raw <= 0) break;
        prev_raw = raw;
    }
    // the last symbol may not 4k alinged
    // end is not include
    int32_t end = cand;
    info->_approx_addresses_or_offsets_end = end;
    info->has_relative_base = 1;
    int32_t approx_num_syms = (end - approx_offset) / elem_size;
    info->_approx_addresses_or_offsets_num = approx_num_syms;
    // The real interval is contained in this approximate interval
    tools_logi("approximate kallsyms_offsets range: [0x%08x, 0x%08x) "
               "count: 0x%08x\n",
               approx_offset, end, approx_num_syms);
    return 0;
}

static int32_t find_approx_addresses_or_offset(kallsym_t *info, char *img, int32_t imglen)
{
    int32_t ret = 0;
    if ((info->arch == ARM64 || info->arch == X86_64) && info->is_64) {
        /*
         * Vendor arm64 kernels can carry kallsyms_offsets even on older
         * version strings such as 4.4, so don't gate the relative-base path
         * purely on the reported kernel version.
         */
        tools_logi("try kallsyms_offsets first for 64-bit relative-base kernel\n");
        ret = find_approx_offsets(info, img, imglen);
        if (!ret) return 0;
    }
    tools_logi("fallback to kallsyms_addresses scan\n");
    ret = find_approx_addresses(info, img, imglen);
    return ret;
}

static int find_num_syms(kallsym_t *info, char *img, int32_t imglen)
{
#define NSYMS_MAX_GAP 10

    int32_t approx_end = info->kallsyms_names_offset;
    // int32_t num_syms_elem_size = get_num_syms_elem_size(info);
    int32_t num_syms_elem_size = 4;

    int32_t approx_num_syms = info->_approx_addresses_or_offsets_num;

    for (int32_t cand = approx_end; cand > approx_end - 4096; cand -= num_syms_elem_size) {
        int nsyms = (int)int_unpack(img + cand, num_syms_elem_size, info->is_be);
        if (!nsyms) continue;
        if (approx_num_syms > nsyms && approx_num_syms - nsyms > NSYMS_MAX_GAP) continue;
        if (nsyms > approx_num_syms && nsyms - approx_num_syms > NSYMS_MAX_GAP) continue;
        // find
        info->kallsyms_num_syms = nsyms;
        info->kallsyms_num_syms_offset = cand;
        break;
    }

    if (!info->kallsyms_num_syms_offset || !info->kallsyms_num_syms) {
        info->kallsyms_num_syms = approx_num_syms - NSYMS_MAX_GAP;
        tools_logw("can't find kallsyms_num_syms, try: 0x%08x\n", info->kallsyms_num_syms);
    } else {
        tools_logi("kallsyms_num_syms offset: 0x%08x, value: 0x%08x\n", info->kallsyms_num_syms_offset,
                   info->kallsyms_num_syms);
    }

    if (info->arch == X86_64 && info->has_relative_base) {
        int32_t begin = info->kallsyms_num_syms_offset - 32;
        if (begin < 0) begin = 0;
        for (int32_t pos = info->kallsyms_num_syms_offset - 8; pos >= begin; pos -= 8) {
            uint64_t value = uint_unpack(img + pos, 8, info->is_be);
            if ((value & 0xffff000000000000ull) == 0xffff000000000000ull) {
                info->kallsyms_relative_base = value;
                info->kernel_base = value;
                tools_logi("kallsyms_relative_base offset: 0x%08x, value: 0x%llx\n", pos,
                           (unsigned long long)value);
                break;
            }
        }
    }
    return 0;
}

static int find_markers_internal(kallsym_t *info, char *img, int32_t imglen, int32_t elem_size)
{
    int32_t cand = info->kallsyms_token_table_offset;

    int64_t marker, last_marker = imglen;
    int count = 0;
    while (cand > 0x10000) {
        marker = int_unpack(img + cand, elem_size, info->is_be);
        if (last_marker > marker) {
            count++;
            if (!marker && count > KSYM_MIN_MARKER) break;
        } else {
            count = 0;
            last_marker = imglen;
        }

        last_marker = marker;
        cand -= elem_size;
    }

    if (count < KSYM_MIN_MARKER) {
        tools_logw("find kallsyms_markers error\n");
        return -1;
    }

    int32_t marker_end = cand + count * elem_size + elem_size;

    // Validate marker values read forward. Each marker is a byte offset into
    // kallsyms_names, which ends at markers_offset (== cand), so every value
    // must be non-negative, strictly less than cand, and the sequence must be
    // non-decreasing. A wrong elem_size (e.g. reading 4-byte markers as 8-byte
    // on a vendor 4.19 kernel that uses unsigned int markers) merges adjacent
    // entries into huge values that still pass the backward decreasing scan
    // above but are nonsense here; reject so find_markers() falls back to the
    // other elem_size instead of trusting a false positive.
    int64_t prev = -1;
    for (int i = 0; i < count; i++) {
        int64_t v = int_unpack(img + cand + i * elem_size, elem_size, info->is_be);
        if (v < 0 || v >= cand || v < prev) {
            tools_logw("kallsyms_markers elem_size %d rejected at [%d] (val 0x%llx)\n", elem_size, i,
                       (unsigned long long)v);
            return -1;
        }
        prev = v;
    }

    info->kallsyms_markers_offset = cand;
    info->_marker_num = count;
    info->kallsyms_markers_elem_size = elem_size;

    tools_logi("kallsyms_markers range: [0x%08x, 0x%08x), count: 0x%08x\n", cand, marker_end, count);
    return 0;
}

static int find_markers_x86_32(kallsym_t *info, char *img, int32_t imglen);

static int find_markers(kallsym_t *info, char *img, int32_t imglen)
{
    /* A backward decreasing-word scan can include data adjacent to an i386
     * marker table.  Validate the complete names/marker relationship before
     * accepting a candidate on this architecture. */
    if (info->arch == X86 && !info->is_64) {
        int rc = find_markers_x86_32(info, img, imglen);
        if (!rc) return 0;
    }

    int32_t elem_size = get_markers_elem_size(info);
    int rc = find_markers_internal(info, img, imglen, elem_size);
    if (rc && elem_size == 8) {
        return find_markers_internal(info, img, imglen, 4);
    }
    return rc;
}

static int decompress_symbol_name(kallsym_t *info, char *img, int32_t *pos_to_next, char *out_type, char *out_symbol)
{
    int32_t pos = *pos_to_next;
    int32_t len = *(uint8_t *)(img + pos++);
    if (len > 0x7F) len = (len & 0x7F) + (*(uint8_t *)(img + pos++) << 7);
    if (!len || len >= KSYM_SYMBOL_LEN) return -1;

    *pos_to_next = pos + len;
    for (int32_t i = 0; i < len; i++) {
        int32_t tokidx = *(uint8_t *)(img + pos + i);
        char *token = info->kallsyms_token_table[tokidx];
        if (!i) { // first character, symbol type
            if (out_type) *out_type = *token;
            token++;
        }
        if (out_symbol) strcat(out_symbol, token);
    }
    return 0;
}

static int is_symbol_name_pos(kallsym_t *info, char *img, int32_t pos, char *symbol)
{
    int32_t len = *(uint8_t *)(img + pos++);
    if (len > 0x7F) len = (len & 0x7F) + (*(uint8_t *)(img + pos++) << 7);
    if (!len || len >= KSYM_SYMBOL_LEN) return 0;
    int32_t symidx = 0;
    for (int32_t i = 0; i < len; i++) {
        int32_t tokidx = *(uint8_t *)(img + pos + i);
        char *token = info->kallsyms_token_table[tokidx];
        if (!i) token++; // ignore symbol type
        int32_t toklen = strlen(token);
        if (strncmp(symbol + symidx, token, toklen)) break;
        symidx += toklen;
    }
    return (int32_t)strlen(symbol) == symidx;
}

static int verify_names_candidate(kallsym_t *info, char *img, int32_t marker_elem_size, int32_t cand)
{
    int32_t pos = cand;
    int32_t test_marker_num = KSYM_FIND_NAMES_USED_MARKER; // check n * 256 symbols

    for (int32_t i = 0;; i++) {
        int32_t len;
         if (pos >= info->kallsyms_markers_offset) return -1;
         len = *(uint8_t *)(img + pos++);
         if (len > 0x7F) {
             if (pos >= info->kallsyms_markers_offset) return -1;
             len = (len & 0x7F) + (*(uint8_t *)(img + pos++) << 7);
         }
        if (!len || len >= KSYM_SYMBOL_LEN) return -1;
        if (pos + len > info->kallsyms_markers_offset) return -1;
        pos += len;
        if (pos >= info->kallsyms_markers_offset) return -1;

        if (i && (i & 0xFF) == 0xFF) { // every 256 symbols
            int32_t marker_index = (i >> 8) + 1;
            int32_t marker_offset = marker_index * marker_elem_size;
            int32_t marker_table_size = info->_marker_num * marker_elem_size;

            if (marker_index >= info->_marker_num) return -1;
            if (marker_offset < 0 || marker_offset > marker_table_size - marker_elem_size) return -1;

            int32_t mark_len = int_unpack(img + info->kallsyms_markers_offset + marker_offset, marker_elem_size,
                                          info->is_be);
            if (pos - cand != mark_len) return -1;
            if (!--test_marker_num) return 0;
        }
    }
}

static int find_names(kallsym_t *info, char *img, int32_t imglen)
{
    int32_t marker_elem_size = get_markers_elem_size(info);

    if (info->_marker_num > KSYM_FIND_NAMES_USED_MARKER) {
        int32_t last_marker =
            (int32_t)int_unpack(img + info->kallsyms_markers_offset + (info->_marker_num - 1) * marker_elem_size,
                                marker_elem_size, info->is_be);
        int32_t guess = info->kallsyms_markers_offset - last_marker;
        int32_t guess_start = guess - 0x10000;
        int32_t guess_end = guess + 0x1000;
        if (guess_start < 0x4000) guess_start = 0x4000;
        if (guess_end > info->kallsyms_markers_offset) guess_end = info->kallsyms_markers_offset;
        for (int32_t cand = guess_start; cand < guess_end; cand++) {
            if (!verify_names_candidate(info, img, marker_elem_size, cand)) {
                info->kallsyms_names_offset = cand;
                tools_logi("kallsyms_names offset: 0x%08x\n", cand);
                return 0;
            }
        }
    }

    // int32_t cand = info->_approx_addresses_or_offsets_offset;
    for (int32_t cand = 0x4000; cand < info->kallsyms_markers_offset; cand++) {
        if (!verify_names_candidate(info, img, marker_elem_size, cand)) {
            info->kallsyms_names_offset = cand;
            tools_logi("kallsyms_names offset: 0x%08x\n", cand);
            return 0;
        }
    }
    tools_loge("find kallsyms_names error\n");
    return -1;

#if 0
    // print all symbol for test
    // if CONFIG_KALLSYMS=y and CONFIG_KALLSYMS_ALL=n
    // kallsyms_names table in kernel image will be truncated, and only functions exported
    int32_t pos = info->kallsyms_names_offset;
    int32_t index = 0;
    char symbol[KSYM_SYMBOL_LEN] = { '\0' };
    while (pos < info->kallsyms_markers_offset) {
        memset(symbol, 0, sizeof(symbol));
        int32_t ret = decompress_symbol_name(info, img, &pos, NULL, symbol);
        if (ret) break;
        tools_logi("index: %d, %08x, symbol: %s\n", index, pos, symbol);
        index++;
    }
#endif
    return 0;
}

/* Validate the complete i386 names/marker relationship.  A backward scan can
 * find a valid-looking prefix followed by unrelated decreasing words, so the
 * number of markers is derived from the number of decompressed name records,
 * not from the length of that backward run. */
static int x86_32_validate_names_and_markers(kallsym_t *info, char *img, int32_t imglen, int32_t *num_out,
                                             int32_t *marker_num_out)
{
    int32_t names = info->kallsyms_names_offset;
    int32_t markers = info->kallsyms_markers_offset;
    int32_t marker_num = info->_marker_num;

    if (names < 0 || markers <= names || markers > imglen || marker_num <= 0) return -1;
    if (imglen < 4 || info->kallsyms_markers_elem_size != 4) return -1;

    int32_t pos = names;
    int32_t num = 0;
    while (pos < markers && (uint8_t)img[pos]) {
        int32_t record = pos;
        if ((num & 0xff) == 0) {
            int32_t marker_index = num >> 8;
            if (marker_index >= marker_num) return -1;
            int64_t marker_pos = (int64_t)markers + (int64_t)marker_index * 4;
            if (marker_pos < 0 || marker_pos > (int64_t)imglen - 4) return -1;
            int64_t marker = int_unpack(img + marker_pos, 4, info->is_be);
            if (marker != (int64_t)(record - names)) return -1;
        }

        int32_t len = *(uint8_t *)(img + pos++);
        if (len > 0x7f) {
            if (pos >= markers) return -1;
            len = (len & 0x7f) + (*(uint8_t *)(img + pos++) << 7);
        }
        if (!len || len >= KSYM_SYMBOL_LEN || len > markers - pos) return -1;
        pos += len;
        if (++num > KSYM_MAX_SYMS) return -1;
    }

    /* kallsyms_markers is four-byte aligned on i386.  Only the zero padding
     * between the final name and that alignment is outside the names stream. */
    if (pos < 0 || pos > markers || markers - pos >= 4) return -1;
    for (int32_t q = pos; q < markers; q++)
        if ((uint8_t)img[q]) return -1;

    int32_t actual_marker_num = (num + 255) >> 8;
    if (num < 1000 || actual_marker_num < KSYM_MIN_MARKER || actual_marker_num > marker_num) return -1;

    *num_out = num;
    *marker_num_out = actual_marker_num;
    return 0;
}

static int x86_32_try_names_candidate(kallsym_t *info, char *img, int32_t imglen, int32_t cand)
{
    if (verify_names_candidate(info, img, 4, cand)) return -1;

    int32_t saved_names = info->kallsyms_names_offset;
    info->kallsyms_names_offset = cand;
    int32_t num = 0, marker_num = 0;
    if (x86_32_validate_names_and_markers(info, img, imglen, &num, &marker_num)) {
        info->kallsyms_names_offset = saved_names;
        return -1;
    }

    info->kallsyms_num_syms = num;
    info->_marker_num = marker_num;
    tools_logi("kallsyms_names offset: 0x%08x\n", cand);
    return 0;
}

static int x86_32_find_names(kallsym_t *info, char *img, int32_t imglen)
{
    if (info->_marker_num > KSYM_FIND_NAMES_USED_MARKER) {
        int32_t last_marker_pos = info->kallsyms_markers_offset + (info->_marker_num - 1) * 4;
        if (last_marker_pos < 0 || last_marker_pos > imglen - 4) return -1;
        int32_t last_marker = (int32_t)int_unpack(img + last_marker_pos, 4, info->is_be);
        int32_t guess = info->kallsyms_markers_offset - last_marker;
        int32_t guess_start = guess - 0x10000;
        int32_t guess_end = guess + 0x1000;
        if (guess_start < 0x4000) guess_start = 0x4000;
        if (guess_end > info->kallsyms_markers_offset) guess_end = info->kallsyms_markers_offset;
        for (int32_t cand = guess_start; cand < guess_end; cand++) {
            if (!x86_32_try_names_candidate(info, img, imglen, cand)) return 0;
        }
    }

    for (int32_t cand = 0x4000; cand < info->kallsyms_markers_offset; cand++) {
        if (!x86_32_try_names_candidate(info, img, imglen, cand)) return 0;
    }
    return -1;
}

static int find_markers_x86_32(kallsym_t *info, char *img, int32_t imglen)
{
    const int32_t elem_size = 4;
    int32_t cand = info->kallsyms_token_table_offset;
    if (cand <= 0x10000 || cand > imglen - elem_size) return -1;

    info->kallsyms_names_offset = 0;
    info->kallsyms_num_syms = 0;
    int64_t last_marker = imglen;
    int32_t count = 0;

    while (cand > 0x10000) {
        int64_t marker = int_unpack(img + cand, elem_size, info->is_be);
        if (last_marker > marker) {
            count++;
            if (!marker && count > KSYM_MIN_MARKER) {
                /* Determine the bounded forward-valid prefix.  It may still
                 * contain trailing non-marker words; the complete names walk
                 * below derives and checks the exact marker count. */
                int32_t valid = 0;
                int64_t prev = -1;
                for (int32_t i = 0; i < count; i++) {
                    int64_t entry_pos = (int64_t)cand + (int64_t)i * elem_size;
                    if (entry_pos < 0 || entry_pos > (int64_t)imglen - elem_size) break;
                    int64_t value = int_unpack(img + entry_pos, elem_size, info->is_be);
                    if (value < 0 || value >= cand || value < prev) break;
                    prev = value;
                    valid++;
                }

                if (valid > KSYM_MIN_MARKER) {
                    info->kallsyms_markers_offset = cand;
                    info->_marker_num = valid;
                    info->kallsyms_markers_elem_size = elem_size;
                    if (!x86_32_find_names(info, img, imglen)) {
                        tools_logi("kallsyms_markers range: [0x%08x, 0x%08x), count: 0x%08x\n", cand,
                                   cand + info->_marker_num * elem_size, info->_marker_num);
                        return 0;
                    }
                }

                info->kallsyms_names_offset = 0;
                info->kallsyms_num_syms = 0;
                count = 0;
                last_marker = imglen;
                cand -= elem_size;
                continue;
            }
        } else {
            count = 0;
            last_marker = imglen;
        }

        last_marker = marker;
        cand -= elem_size;
    }

    return -1;
}

static int arm64_verify_pid_vnr_window(kallsym_t *info, char *img, int32_t imglen, int32_t offset, int back, int fwd,
                                       int generic_sp)
{
    for (int i = -back; i < fwd; i++) {
        int32_t insn_offset = offset + i * 4;
        if (insn_offset < 0 || insn_offset + 4 > imglen) continue;
        uint32_t insn = uint_unpack(img + insn_offset, 4, 0);
        enum aarch64_insn_encoding_class enc = aarch64_get_insn_class(insn);
        if (enc == AARCH64_INSN_CLS_BR_SYS) {
            if (aarch64_insn_extract_system_reg(insn) == AARCH64_INSN_SPCLREG_SP_EL0) {
                tools_logi("pid_vnr verfied sp_el0, insn: 0x%x (off %+d)\n", insn, i);
                info->current_type = SP_EL0;
                return 0;
            }
        }
        if (generic_sp && i >= 0) {
            if (enc == AARCH64_INSN_CLS_DP_IMM) {
                u32 rn = aarch64_insn_decode_register(AARCH64_INSN_REGTYPE_RN, insn);
                if (rn == AARCH64_INSN_REG_SP) {
                    tools_logi("pid_vnr verfied sp, insn: 0x%x\n", insn);
                    info->current_type = SP;
                    return 0;
                }
            }
        }
    }
    return -1;
}

static int arm64_verify_pid_vnr(kallsym_t *info, char *img, int32_t imglen, int32_t offset, int wide)
{
    // strict pass: 'current' loaded in the first instructions of the entry
    if (!wide) return arm64_verify_pid_vnr_window(info, img, imglen, offset, 0, 6, 1);
    // wide pass: LTO/ICF folded kernels may point the kallsyms entry into
    // the middle of the surviving function, so 'current' (mrs sp_el0) can
    // sit right before the entry or further in; only the sp_el0 system
    // register read is a strong enough signal to scan a wider window with
    return arm64_verify_pid_vnr_window(info, img, imglen, offset, 4, 12, 0);
}

static int correct_addresses_or_offsets_by_vectors(kallsym_t *info, char *img, int32_t imglen)
{
    // vectors .align 11
    // todo: tramp_vectors .align 11
    int32_t pos = info->kallsyms_names_offset;
    int32_t index = 0, vector_index = 0, pid_vnr_index = 0;
    char symbol[KSYM_SYMBOL_LEN] = { '\0' };
    while (pos < info->kallsyms_markers_offset) {
        memset(symbol, 0, sizeof(symbol));
        int32_t ret = decompress_symbol_name(info, img, &pos, NULL, symbol);
        if (ret) return ret;

        if (!vector_index && !strcmp(symbol, "vectors")) {
            vector_index = index;
        } else if (!pid_vnr_index && !strcmp(symbol, "pid_vnr")) {
            pid_vnr_index = index;
        }
        if (vector_index && pid_vnr_index) {
            tools_logi("names table vector index: 0x%08x, pid_vnr index: 0x%08x\n", vector_index, pid_vnr_index);
            break;
        }
        index++;
    }

    if (pos >= info->kallsyms_markers_offset) {
        tools_loge("no verify symbol in names table\n");
        return -1;
    }

    int32_t elem_size = info->has_relative_base ? get_offsets_elem_size(info) : get_addresses_elem_size(info);

    uint64_t base_cand[3] = { 0 };
    int base_cand_num = 1;

    if (!info->has_relative_base) {
        uint64_t base = uint_unpack(img + info->_approx_addresses_or_offsets_offset, elem_size, info->is_be);
        base_cand[0] = base;
        if (info->kernel_base) {
            base_cand[base_cand_num++] = info->kernel_base;
        }
        if (info->kernel_base != ELF64_KERNEL_MIN_VA) {
            base_cand[base_cand_num++] = ELF64_KERNEL_MIN_VA;
        }
    }

    int32_t search_start = info->_approx_addresses_or_offsets_offset;
    int32_t max_shift = info->_approx_addresses_or_offsets_num - info->kallsyms_num_syms;
    if (max_shift < 0) max_shift = 0;
    int32_t search_end = search_start + (max_shift + 1) * elem_size;
    int32_t pid_vnr_limit = info->_approx_addresses_or_offsets_end - pid_vnr_index * elem_size;
    if (search_end > pid_vnr_limit) search_end = pid_vnr_limit;

    int break_flag = 0;
    // pass 0 verifies pid_vnr strictly within its first instructions; pass 1
    // widens the window for LTO/ICF folded kernels whose pid_vnr entry is
    // mid-function, only matching the strong sp_el0 system register read
    for (int pass = 0; pass < 2 && !break_flag; pass++) {
    for (int i = 0; i < base_cand_num; i++) {
        uint64_t base = base_cand[i];

        for (pos = search_start; pos < search_end; pos += elem_size) {
            int32_t vector_offset = uint_unpack(img + pos + vector_index * elem_size, elem_size, info->is_be) - base;
            int32_t vector_next_offset =
                uint_unpack(img + pos + vector_index * elem_size + elem_size, elem_size, info->is_be) - base;
            if (vector_next_offset - vector_offset >= 0x600 && (vector_offset & ((1 << 11) - 1)) == 0) {
                int32_t pid_vnr_offset =
                    uint_unpack(img + pos + pid_vnr_index * elem_size, elem_size, info->is_be) - base;
                if (!arm64_verify_pid_vnr(info, img, imglen, pid_vnr_offset, pass)) {
                    tools_logi("vectors index: %d, offset: 0x%08x\n", vector_index, vector_offset);
                    tools_logi("pid_vnr offset: 0x%08x\n", pid_vnr_offset);
                    info->kernel_base = base;
                    break_flag = 1;
                    break;
                }
            }
        }

        if (break_flag) break;
    }
    }

    if (pos >= search_end) {
        tools_loge("can't locate vectors\n");
        return -1;
    }

    if (info->has_relative_base) {
        info->kallsyms_offsets_offset = pos;
        tools_logi("kallsyms_offsets offset: 0x%08x\n", pos);
    } else {
        info->kallsyms_addresses_offset = pos;
        tools_logi("kallsyms_addresses offset: 0x%08x\n", pos);
        tools_logi("kernel base address: 0x%08llx\n", info->kernel_base);
    }

    return 0;
}

static int correct_addresses_or_offsets_by_banner(kallsym_t *info, char *img, int32_t imglen)
{
    int32_t pos = info->kallsyms_names_offset;
    int32_t index = 0;
    char symbol[KSYM_SYMBOL_LEN] = { '\0' };

    while (pos < info->kallsyms_markers_offset) {
        memset(symbol, 0, sizeof(symbol));
        int32_t ret = decompress_symbol_name(info, img, &pos, NULL, symbol);
        if (ret) return ret;

        if (!strcmp(symbol, "linux_banner")) {
            tools_logi("names table linux_banner index: 0x%08x\n", index);
            break;
        }
        if (!strcmp(symbol, "pid_vnr")) {
        }
        index++;
    }

    if (pos >= info->kallsyms_markers_offset) {
        tools_loge("no linux_banner in names table\n");
        return -1;
    }
    info->symbol_banner_idx = -1;

    // find correct addresses or offsets
    for (int i = 0; i < info->banner_num; i++) {
        int32_t target_offset = info->linux_banner_offset[i];

        int32_t elem_size = info->has_relative_base ? get_offsets_elem_size(info) : get_addresses_elem_size(info);
        pos = info->_approx_addresses_or_offsets_offset;

        /* Search a wider window: the approximate start can be off by more
         * than 4KB when percpu entries or padding precede the real table. */
        int32_t end = pos + 65536 + elem_size;
        if (end > imglen) end = imglen;
        for (; pos < end; pos += elem_size) {
            if (info->has_relative_base) {
                /* relative-base: entries are already flat offsets (possibly
                 * percpu-encoded as -1 - offset) */
                int32_t raw = (int32_t)int_unpack(img + pos + index * elem_size, elem_size, info->is_be);
                if ((uint32_t)raw == (uint32_t)target_offset) {
                    info->has_absolute_percpu = 0;
                    break;
                }
                if (raw < 0 && -1 - raw == target_offset) {
                    info->has_absolute_percpu = 1;
                    tools_logi("x86 kallsyms uses absolute percpu offsets\n");
                    break;
                }
                continue;
            }
            uint64_t base = uint_unpack(img + pos, elem_size, info->is_be);
            int32_t offset = (int32_t)(uint_unpack(img + pos + index * elem_size, elem_size, info->is_be) - base);
            if (offset == target_offset) break;
        }
        if (pos < end) {
            info->symbol_banner_idx = i;
            tools_logi("linux_banner index: %d\n", i);
            break;
        }
    }
    if (info->symbol_banner_idx < 0) {
        tools_loge("correct address or offsets error\n");
        return -1;
    }

    int32_t elem_size = info->has_relative_base ? get_offsets_elem_size(info) : get_addresses_elem_size(info);

    if (info->has_relative_base) {
        info->kallsyms_offsets_offset = pos;
        tools_logi("kallsyms_offsets offset: 0x%08x\n", pos);
    } else {
        info->kallsyms_addresses_offset = pos;
        tools_logi("kallsyms_addresses offset: 0x%08x\n", pos);
        info->kernel_base = uint_unpack(img + info->kallsyms_addresses_offset, elem_size, info->is_be);
        tools_logi("kernel base address: 0x%llx\n", info->kernel_base);
    }

    if (info->arch == ARM64) {
        int32_t pid_vnr_offset = get_symbol_offset(info, img, "pid_vnr");
        if (arm64_verify_pid_vnr(info, img, imglen, pid_vnr_offset, 0)) {
            tools_logw("pid_vnr verification failed\n");
        }
    }

    return 0;
}

static int correct_addresses_or_offsets_x86_32_no_all(kallsym_t *info, char *img, int32_t imglen);

/* x86_64 (and x86) kernels with CONFIG_KALLSYMS_BASE_RELATIVE lay out the
 * tables contiguously as:
 *   [kallsyms_offsets: num_syms * 4][kallsyms_relative_base: 8]
 *   [kallsyms_num_syms: 4][kallsyms_names ...][kallsyms_markers ...]
 * so once names/markers are known the exact symbol count follows by walking
 * the names table, and the offsets table is derived by subtraction.  This
 * breaks the chicken-and-egg of the banner-based locator, which needs the
 * offsets table (via the approximate scan) before it can verify anything. */
static int correct_addresses_or_offsets_x86_derived(kallsym_t *info, char *img, int32_t imglen)
{
    if (info->arch == X86 && !info->is_64) {
        int rc = correct_addresses_or_offsets_x86_32_no_all(info, img, imglen);
        if (!rc) return 0;
    }
    if (info->arch != X86_64 && info->arch != X86) return -1;
    if (!info->kallsyms_names_offset || !info->kallsyms_markers_offset) return -1;
    if (info->kallsyms_names_offset >= info->kallsyms_markers_offset) return -1;

    /* Walk the names table to count symbols exactly. */
    int32_t pos = info->kallsyms_names_offset;
    int32_t num = 0;
    while (pos < info->kallsyms_markers_offset) {
        int32_t len = *(uint8_t *)(img + pos++);
        if (len > 0x7F) {
            if (pos >= info->kallsyms_markers_offset) return -1;
            len = (len & 0x7F) + (*(uint8_t *)(img + pos++) << 7);
        }
        if (!len || len >= KSYM_SYMBOL_LEN) return -1;
        pos += len;
        num++;
    }
    if (pos != info->kallsyms_markers_offset || num < 1000) return -1;

    int32_t elem_size = info->is_64 ? 4 : 4; /* kallsyms_offsets entries are s32 on both */
    int32_t tail = info->is_64 ? 12 : 12;    /* relative_base(8 on 64-bit) + num_syms(4) */
    if (!info->is_64) tail = 8;              /* 32-bit: relative_base is 4 bytes + num_syms 4 */
    int32_t offsets_end = info->kallsyms_names_offset - tail;
    int32_t offsets_start = offsets_end - (int32_t)num * elem_size;
    if (offsets_start < 0x1000) return -1;

    /* Verify: find linux_banner in names, check its offsets entry equals the
     * banner's flat offset. */
    char symbol[KSYM_SYMBOL_LEN] = { '\0' };
    pos = info->kallsyms_names_offset;
    int32_t index = 0;
    int32_t banner_idx = -1;
    while (pos < info->kallsyms_markers_offset) {
        memset(symbol, 0, sizeof(symbol));
        if (decompress_symbol_name(info, img, &pos, NULL, symbol)) return -1;
        if (!strcmp(symbol, "linux_banner")) { banner_idx = index; break; }
        index++;
    }
    if (banner_idx < 0 || info->banner_num < 1) return -1;
    int32_t entry = (int32_t)int_unpack(img + offsets_start + banner_idx * elem_size, elem_size, info->is_be);
    int32_t target = info->linux_banner_offset[info->banner_num - 1];
    if ((uint32_t)entry != (uint32_t)target && !(entry < 0 && -1 - entry == target)) {
        /* try the first banner too */
        target = info->linux_banner_offset[0];
        if ((uint32_t)entry != (uint32_t)target && !(entry < 0 && -1 - entry == target)) {
            tools_logw("x86 derived offsets table failed banner check (entry 0x%x vs target 0x%x)\n",
                       (uint32_t)entry, (uint32_t)target);
            return -1;
        }
    }

    info->has_relative_base = 1;
    info->kallsyms_num_syms = num;
    info->kallsyms_num_syms_offset = info->kallsyms_names_offset - 4;
    info->kallsyms_offsets_offset = offsets_start;
    info->_approx_addresses_or_offsets_offset = offsets_start;
    info->_approx_addresses_or_offsets_end = offsets_end;
    info->_approx_addresses_or_offsets_num = num;
    if (info->is_64) {
        uint64_t rb = uint_unpack(img + offsets_end, 8, info->is_be);
        if ((rb & 0xffff000000000000ull) == 0xffff000000000000ull) {
            info->kallsyms_relative_base = rb;
            info->kernel_base = rb;
            tools_logi("kallsyms_relative_base offset: 0x%08x, value: 0x%llx\n", offsets_end,
                       (unsigned long long)rb);
        } else {
            info->kallsyms_relative_base = 0xffffffff81000000ull;
            info->kernel_base = 0xffffffff81000000ull;
        }
    } else {
        uint32_t rb = (uint32_t)int_unpack(img + offsets_end, 4, info->is_be);
        info->kallsyms_relative_base = rb;
        info->kernel_base = rb ? rb : 0xc0000000ull;
    }
    info->symbol_banner_idx = 0;
    info->is_kallsysms_all_yes = 1;
    tools_logi("x86 derived kallsyms_offsets: [0x%08x, 0x%08x) num_syms: 0x%08x\n", offsets_start, offsets_end, num);
    return 0;
}

static int x86_32_verify_fentry_call(char *img, int32_t imglen, int32_t offset, int32_t fentry_offset)
{
    if (imglen < 16 || offset < 0 || offset > imglen - 16 || fentry_offset < 0 || fentry_offset >= imglen) return 0;
    const uint8_t *code = (const uint8_t *)img + offset;

    /* Debian i386 uses -pg: the function starts with a five-byte call to
     * __fentry__, followed by push %ebp; mov %esp,%ebp. */
    if (code[0] != 0xe8 || code[5] != 0x55 || code[6] != 0x89 || code[7] != 0xe5) return 0;
    int32_t rel = (int32_t)int_unpack(img + offset + 1, 4, 0);
    int64_t target = (int64_t)offset + 5 + rel;
    return target == fentry_offset;
}

/* CONFIG_KALLSYMS_ALL=n removes the data/banner anchors used by the generic
 * x86 locator.  The standard adjacent offsets/relative-base/count layout is
 * still present.  Validate it without those anchors: the complete compressed
 * names stream and every marker, the stored count, the complete monotonic
 * offsets table, and two independent text symbols whose __fentry__ calls must
 * resolve exactly. */
static int correct_addresses_or_offsets_x86_32_no_all(kallsym_t *info, char *img, int32_t imglen)
{
    if (info->arch != X86 || info->is_64) return -1;

    int32_t names = info->kallsyms_names_offset;
    int32_t markers = info->kallsyms_markers_offset;
    if (names < 8 || markers <= names || markers > imglen) return -1;

    int32_t num = 0, marker_num = 0;
    if (x86_32_validate_names_and_markers(info, img, imglen, &num, &marker_num)) return -1;

    uint32_t stored_num = (uint32_t)int_unpack(img + names - 4, 4, info->is_be);
    if (stored_num != (uint32_t)num) return -1;
    uint32_t relative_base = (uint32_t)uint_unpack(img + names - 8, 4, info->is_be);
    if (!(relative_base & 0x80000000u) || (relative_base & 0xfffu)) return -1;

    int64_t offsets_end = (int64_t)names - 8;
    int64_t offsets_start64 = offsets_end - (int64_t)num * 4;
    if (offsets_start64 < 0x1000 || offsets_end > imglen) return -1;
    int32_t offsets_start = (int32_t)offsets_start64;

    int32_t pos = names;
    int32_t index = 0;
    int32_t banner_idx = -1, start_kernel_idx = -1, lookup_name_idx = -1, fentry_idx = -1;
    char symbol[KSYM_SYMBOL_LEN] = { 0 };
    while (pos < markers && (uint8_t)img[pos]) {
        memset(symbol, 0, sizeof(symbol));
        if (decompress_symbol_name(info, img, &pos, NULL, symbol)) return -1;
        if (!strcmp(symbol, "linux_banner")) banner_idx = index;
        if (!strcmp(symbol, "start_kernel")) start_kernel_idx = index;
        if (!strcmp(symbol, "kallsyms_lookup_name")) lookup_name_idx = index;
        if (!strcmp(symbol, "__fentry__")) fentry_idx = index;
        index++;
    }
    if (index != num || banner_idx >= 0 || start_kernel_idx < 0 || lookup_name_idx < 0 || fentry_idx < 0) return -1;

    /* This fallback intentionally handles the common non-absolute-percpu
     * layout only.  Negative or out-of-image entries reject it rather than
     * being misinterpreted as flat offsets. */
    uint32_t prev = 0;
    for (int32_t i = 0; i < num; i++) {
        int32_t raw = (int32_t)int_unpack(img + offsets_start + i * 4, 4, info->is_be);
        if (raw < 0 || (uint32_t)raw >= (uint32_t)imglen || (i && (uint32_t)raw < prev)) return -1;
        prev = (uint32_t)raw;
    }

    int32_t start_kernel_offset =
        (int32_t)int_unpack(img + offsets_start + start_kernel_idx * 4, 4, info->is_be);
    int32_t lookup_name_offset =
        (int32_t)int_unpack(img + offsets_start + lookup_name_idx * 4, 4, info->is_be);
    int32_t fentry_offset = (int32_t)int_unpack(img + offsets_start + fentry_idx * 4, 4, info->is_be);
    if (!x86_32_verify_fentry_call(img, imglen, start_kernel_offset, fentry_offset) ||
        !x86_32_verify_fentry_call(img, imglen, lookup_name_offset, fentry_offset)) {
        tools_logw("x86_32 no-ALL offsets failed __fentry__ disassembly checks\n");
        return -1;
    }

    info->has_relative_base = 1;
    info->has_absolute_percpu = 0;
    info->kallsyms_num_syms = num;
    info->kallsyms_num_syms_offset = names - 4;
    info->kallsyms_offsets_offset = offsets_start;
    info->_approx_addresses_or_offsets_offset = offsets_start;
    info->_approx_addresses_or_offsets_end = (int32_t)offsets_end;
    info->_approx_addresses_or_offsets_num = num;
    info->_marker_num = marker_num;
    info->kallsyms_relative_base = relative_base;
    info->kernel_base = relative_base;
    info->symbol_banner_idx = -1;
    info->is_kallsysms_all_yes = 0;
    info->x86_offsets_bias = 0;
    info->x86_offsets_indexed = 0;

    tools_logi("x86_32 no-ALL kallsyms_offsets: [0x%08x, 0x%08x), num_syms: 0x%08x, relative_base: 0x%08x\n",
               offsets_start, (int32_t)offsets_end, num, relative_base);
    tools_logi("start_kernel offset: 0x%08x, kallsyms_lookup_name offset: 0x%08x\n", start_kernel_offset,
               lookup_name_offset);
    return 0;
}

/* Some distro x86_64 kernels (observed: Ubuntu 7.3.0-10-generic bzImage) do NOT
 * place kallsyms_offsets immediately before kallsyms_names; instead the offsets
 * table sits right after kallsyms_token_index, i.e. the in-image order is
 *   [num_syms][names][markers][token_table][token_index][offsets(num*4)]
 * (kallsyms_relative_base is absent from the symbol table in that build and is
 *  implicitly the default kernel text base 0xffffffff81000000).  Detect this
 * layout by walking the names table for the exact symbol count, then checking
 * that exactly num*4 bytes are available between the end of the token_index and
 * a plausible end, and that the banner's offsets entry decodes to a banner flat
 * offset under a constant base derived from the banner itself.  On success the
 * whole table is adopted and symbol resolution works unchanged because
 * get_symbol_index_offset() reads s32 entries at kallsyms_offsets_offset. */
/* Some distro x86_64 kernels (observed: Ubuntu 7.3.0-10-generic bzImage) place
 * kallsyms_offsets NOT adjacent to kallsyms_names; the table lives elsewhere
 * in .rodata and every entry equals (flat_offset - bias) for a constant bias
 * (signed s32, percpu entries use the -1-offset encoding).  Locate the table
 * by walking the names table for the exact symbol count, then scanning the
 * image for a start P such that, for a constant bias E derived from the
 * linux_banner anchor, entry[banner_idx] + E == banner flat offset AND
 * entry[kallsyms_names_idx] + E == kallsyms_names_offset.  On success the whole
 * table is adopted; get_symbol_index_offset() applies x86_offsets_bias. */
/* Modern self-relative layout (kernel 6.1+; observed on Ubuntu 7.0.0-42 and
 * 7.3 bzImages).  kallsyms_offsets sits immediately after kallsyms_token_index
 * (4-aligned) and every entry is emitted self-relative:
 *     entry[k] = addr[k] - (kallsyms_offsets_va + 4 * k)
 * hence, with P = kallsyms_offsets flat offset,
 *     flat[k]  = entry[k] + 4 * k + P
 * This reproduces /boot/System.map byte-exactly on Ubuntu 7.0.0-42-generic
 * for all 233144 symbols, including linux_banner and start_kernel.
 * Detection is anchor-free: walk the names table for num_syms, verify the
 * banner entry and the kallsyms_names entry decode to their known flat
 * offsets, then require monotonic non-decreasing decoded addresses for every
 * symbol and that >= 97% land inside the flat image.  No bias search. */
static int correct_addresses_or_offsets_x86_self_relative(kallsym_t *info, char *img, int32_t imglen)
{
    if (info->arch != X86_64 && info->arch != X86) return -1;
    if (!info->is_64) return -1;
    if (!info->kallsyms_names_offset || !info->kallsyms_markers_offset) return -1;
    if (info->kallsyms_names_offset >= info->kallsyms_markers_offset) return -1;
    if (info->banner_num < 1) return -1;
    if (!info->kallsyms_token_index_offset) return -1;
    tools_logi("[selfrel] enter names=0x%x markers=0x%x tokidx=0x%x banners=%d imglen=0x%x\n",
               info->kallsyms_names_offset, info->kallsyms_markers_offset,
               info->kallsyms_token_index_offset, info->banner_num, imglen);

    /* Walk the names table once: count symbols, record linux_banner,
     * kallsyms_names and start_kernel indices. */
    int32_t pos = info->kallsyms_names_offset;
    int32_t num = 0;
    int32_t banner_idx = -1, names_idx = -1, sk_idx = -1, fentry_idx = -1;
    char symbol[KSYM_SYMBOL_LEN] = { 0 };
    while (pos < info->kallsyms_markers_offset) {
        memset(symbol, 0, sizeof(symbol));
        int32_t pm = pos;
        if (decompress_symbol_name(info, img, &pos, NULL, symbol)) {
            /* The names table is padded to a 4-byte boundary with zero bytes
             * before kallsyms_markers; tolerate a short all-zero tail. */
            int32_t extra = 0;
            for (int32_t q = pm; q < info->kallsyms_markers_offset; q++)
                if ((uint8_t)img[q]) break;
                else extra++;
            if (num > 1000 && pm + extra == info->kallsyms_markers_offset) {
                pos = info->kallsyms_markers_offset;
                num += extra; /* pad bytes counted as index slots */
                break;
            }
            tools_logi("[selfrel] decode fail at num=%d pos=0x%x byte=0x%02x\n", num, pm,
                       (uint8_t)img[pm]);
            return -1;
        }
        if (banner_idx < 0 && !strcmp(symbol, "linux_banner")) banner_idx = num;
        if (names_idx < 0 && !strcmp(symbol, "kallsyms_names")) names_idx = num;
        if (sk_idx < 0 && !strcmp(symbol, "start_kernel")) sk_idx = num;
        if (fentry_idx < 0 && !strcmp(symbol, "__fentry__")) fentry_idx = num;
        num++;
    }
    if (pos != info->kallsyms_markers_offset || num < 1000) {
        tools_logi("[selfrel] walk end pos=0x%x markers=0x%x num=%d b=%d n=%d\n", pos,
                   info->kallsyms_markers_offset, num, banner_idx, names_idx);
        return -1;
    }
    if (banner_idx < 0 || names_idx < 0) {
        tools_logi("[selfrel] anchors missing b=%d n=%d\n", banner_idx, names_idx);
        return -1;
    }
    tools_logi("[selfrel] walk ok num=%d banner=%d names=%d sk=%d fentry=%d\n", num, banner_idx, names_idx,
               sk_idx, fentry_idx);

    /* Offsets table starts right after token_index (256 u16 = 512 bytes). */
    int32_t P = (info->kallsyms_token_index_offset + 512 + 3) & ~3;
    if (P < 0x1000 || P + (int32_t)num * 4 > imglen) return -1;

    /* Anchor 1: linux_banner must decode to the banner's flat offset.  Try
     * every recorded banner; the banner list is indexed by preference. */
    int matched_b = -1;
    for (int b = 0; b < info->banner_num; b++) {
        int32_t tgt = info->linux_banner_offset[b];
        int32_t e = (int32_t)int_unpack(img + P + banner_idx * 4, 4, info->is_be);
        if ((uint32_t)((uint32_t)e + 4u * (uint32_t)banner_idx + (uint32_t)P) == (uint32_t)tgt) {
            matched_b = b;
            break;
        }
    }
    if (matched_b < 0) {
        tools_logi("x86 self-relative: banner anchor mismatch at P=0x%08x\n", P);
        return -1;
    }

    /* Anchor 2: the kallsyms_names symbol must decode to the names table. */
    {
        int32_t e = (int32_t)int_unpack(img + P + names_idx * 4, 4, info->is_be);
        uint32_t f = (uint32_t)e + 4u * (uint32_t)names_idx + (uint32_t)P;
        if (f != (uint32_t)info->kallsyms_names_offset) {
            tools_logi("x86 self-relative: kallsyms_names anchor mismatch (0x%08x vs 0x%08x)\n",
                       f, (uint32_t)info->kallsyms_names_offset);
            return -1;
        }
    }

    /* Global validation: decoded addresses must land inside the flat image.
     * The self-relative entries are sorted by address, but the kernel links
     * a handful of objects below the text base (percpu, init stubs), so we
     * only require that the vast majority are in range and that the sequence
     * is non-decreasing apart from a small number of exceptions. */
    {
        int32_t okc = 0, baddrop = 0;
        int32_t prev = INT32_MIN;
        for (int32_t k = 0; k < num; k++) {
            int32_t x = (int32_t)int_unpack(img + P + k * 4, 4, info->is_be);
            if (x < prev) baddrop++;
            prev = x;
            uint32_t f = (uint32_t)x + 4u * (uint32_t)k + (uint32_t)P;
            if (f <= (uint32_t)imglen) okc++;
        }
        tools_logi("[selfrel] range %d/%d, backward %d\n", okc, num, baddrop);
        if (baddrop * 100 > num) {
            tools_logi("x86 self-relative: too unordered (%d/%d)\n", baddrop, num);
            return -1;
        }
        if (okc * 100 < num * 97) {
            tools_logi("x86 self-relative: only %d/%d in range\n", okc, num);
            return -1;
        }
    }

    /* Hook-site sanity: start_kernel must land on a plausible prologue. */
    int hookable = 0;
    if (sk_idx >= 0) {
        int32_t x = (int32_t)int_unpack(img + P + sk_idx * 4, 4, info->is_be);
        int32_t off = (int32_t)((uint32_t)x + 4u * (uint32_t)sk_idx + (uint32_t)P);
        if (off >= 0x1000 && off + 16 <= imglen) {
            const uint8_t *c = (const uint8_t *)img + off;
            static const uint8_t nop5[5] = { 0x0f, 0x1f, 0x44, 0x00, 0x00 };
            static const uint8_t endbr[4] = { 0xf3, 0x0f, 0x1e, 0xfa };
            if (!memcmp(c, nop5, 5) || !memcmp(c, endbr, 4)) {
                hookable = 1;
            } else if (c[0] == 0xe8) {
                int32_t rel = (int32_t)int_unpack(img + off + 1, 4, info->is_be);
                int32_t target = off + 5 + rel;
                if (target >= 0 && target < imglen) hookable = 1;
                if (fentry_idx >= 0) {
                    int32_t fx = (int32_t)int_unpack(img + P + fentry_idx * 4, 4, info->is_be);
                    int32_t fe = (int32_t)((uint32_t)fx + 4u * (uint32_t)fentry_idx + (uint32_t)P);
                    if (target == fe) hookable = 1;
                }
            } else if (!memcmp(c, endbr, 4) && c[4] == 0xe8) {
                int32_t rel = (int32_t)int_unpack(img + off + 5, 4, info->is_be);
                int32_t target = off + 9 + rel;
                if (target >= 0 && target < imglen) hookable = 1;
            }
        }
    }
    if (!hookable)
        tools_logw("x86 self-relative: start_kernel hook site not recognized (continuing)\n");

    info->has_relative_base = 1;
    info->kallsyms_num_syms = num;
    info->kallsyms_num_syms_offset = info->kallsyms_names_offset - 4;
    info->kallsyms_offsets_offset = P;
    info->_approx_addresses_or_offsets_offset = P;
    info->_approx_addresses_or_offsets_end = P + num * 4;
    info->_approx_addresses_or_offsets_num = num;
    info->kallsyms_relative_base = 0xffffffff81000000ull;
    info->kernel_base = 0xffffffff81000000ull;
    info->symbol_banner_idx = matched_b;
    info->is_kallsysms_all_yes = 1;
    info->has_absolute_percpu = 0;
    info->x86_offsets_bias = 0;
    info->x86_offsets_indexed = 1;
    tools_logi("x86 self-relative kallsyms_offsets: [0x%08x, 0x%08x) num_syms: 0x%08x "
               "(banner_idx %d, hook %s)\n",
               P, P + num * 4, num, matched_b, hookable ? "yes" : "no");
    return 0;
}

/* Post-token-index table with CONFIG_KALLSYMS_ABSOLUTE_PERCPU encoding.
 * Each negative entry is stored as -1 - flat_offset (not as a self-relative
 * displacement).  This layout occurs on Android-x86 kernels such as Bliss
 * Zenith 6.9.9.  The table does not contain kallsyms_names itself, so the
 * generic self-relative and two-anchor heuristics cannot recognize it. */
static int correct_addresses_or_offsets_x86_absolute_percpu(kallsym_t *info, char *img, int32_t imglen)
{
    if (info->arch != X86_64 || !info->is_64) return -1;
    if (!info->kallsyms_names_offset || !info->kallsyms_markers_offset ||
        !info->kallsyms_token_index_offset || info->banner_num < 1)
        return -1;
    if (info->kallsyms_names_offset >= info->kallsyms_markers_offset) return -1;

    int32_t pos = info->kallsyms_names_offset;
    int32_t num = 0, banner_idx = -1, sk_idx = -1, fentry_idx = -1;
    char symbol[KSYM_SYMBOL_LEN] = { 0 };
    while (pos < info->kallsyms_markers_offset) {
        int32_t pm = pos;
        memset(symbol, 0, sizeof(symbol));
        if (decompress_symbol_name(info, img, &pos, NULL, symbol)) {
            /* Zero bytes after the last real record are alignment padding,
             * not additional symbols.  Do not include them in num_syms. */
            int allzero = 1;
            for (int32_t q = pm; q < info->kallsyms_markers_offset; q++) {
                if ((uint8_t)img[q]) {
                    allzero = 0;
                    break;
                }
            }
            if (num > 1000 && allzero) {
                pos = info->kallsyms_markers_offset;
                break;
            }
            return -1;
        }
        if (banner_idx < 0 && !strcmp(symbol, "linux_banner")) banner_idx = num;
        if (sk_idx < 0 && !strcmp(symbol, "start_kernel")) sk_idx = num;
        if (fentry_idx < 0 && !strcmp(symbol, "__fentry__")) fentry_idx = num;
        num++;
    }
    if (pos != info->kallsyms_markers_offset || num < 1000 || banner_idx < 0) return -1;

    int32_t table = (info->kallsyms_token_index_offset + 512 + 3) & ~3;
    if (table < 0x1000 || table + num * 4 > imglen) return -1;

    int matched = -1, absolute_percpu = 0;
    for (int b = 0; b < info->banner_num; b++) {
        int32_t raw = (int32_t)int_unpack(img + table + banner_idx * 4, 4, info->is_be);
        int32_t target = info->linux_banner_offset[b];
        if ((uint32_t)raw == (uint32_t)target) {
            matched = b;
            absolute_percpu = 0;
            break;
        }
        if (raw < 0 && -1 - raw == target) {
            matched = b;
            absolute_percpu = 1;
            break;
        }
    }
    if (matched < 0) return -1;

    /* Validate the whole table, not just the anchor.  Decoded addresses must
     * be almost entirely in the flat image and sorted, with a small allowance
     * for linker-specific/percpu discontinuities. */
    int32_t in_range = 0, backward = 0;
    uint32_t previous = 0;
    for (int32_t k = 0; k < num; k++) {
        int32_t raw = (int32_t)int_unpack(img + table + k * 4, 4, info->is_be);
        uint32_t flat = absolute_percpu && raw < 0 ? (uint32_t)(-1 - raw) : (uint32_t)raw;
        if (flat <= (uint32_t)imglen) in_range++;
        if (k && flat < previous) backward++;
        previous = flat;
    }
    if (in_range * 100 < num * 97 || backward * 100 > num) return -1;

    /* Require a real start_kernel prologue when that symbol is present. */
    if (sk_idx >= 0) {
        int32_t raw = (int32_t)int_unpack(img + table + sk_idx * 4, 4, info->is_be);
        uint32_t off = absolute_percpu && raw < 0 ? (uint32_t)(-1 - raw) : (uint32_t)raw;
        if (off < 0x1000 || off + 16 > (uint32_t)imglen) return -1;
        const uint8_t *code = (const uint8_t *)img + off;
        static const uint8_t nop5[5] = { 0x0f, 0x1f, 0x44, 0x00, 0x00 };
        static const uint8_t endbr[4] = { 0xf3, 0x0f, 0x1e, 0xfa };
        int hookable = !memcmp(code, nop5, 5) || !memcmp(code, endbr, 4);
        if (!hookable && code[0] == 0xe8) {
            int32_t rel = (int32_t)int_unpack(img + off + 1, 4, info->is_be);
            int32_t target = off + 5 + rel;
            if (fentry_idx >= 0) {
                int32_t fraw = (int32_t)int_unpack(img + table + fentry_idx * 4, 4, info->is_be);
                uint32_t fentry = absolute_percpu && fraw < 0 ? (uint32_t)(-1 - fraw) : (uint32_t)fraw;
                if ((uint32_t)target == fentry) hookable = 1;
            } else if (target >= 0 && target < imglen) {
                hookable = 1;
            }
        }
        if (!hookable) return -1;
    }

    info->has_relative_base = 1;
    info->has_absolute_percpu = absolute_percpu;
    info->kallsyms_num_syms = num;
    info->kallsyms_num_syms_offset = info->kallsyms_names_offset - 4;
    info->kallsyms_offsets_offset = table;
    info->_approx_addresses_or_offsets_offset = table;
    info->_approx_addresses_or_offsets_end = table + num * 4;
    info->_approx_addresses_or_offsets_num = num;
    info->kallsyms_relative_base = 0xffffffff81000000ull;
    info->kernel_base = 0xffffffff81000000ull;
    info->symbol_banner_idx = matched;
    info->is_kallsysms_all_yes = 1;
    info->x86_offsets_bias = 0;
    info->x86_offsets_indexed = 0;
    tools_logi("x86 absolute-percpu kallsyms_offsets: [0x%08x, 0x%08x) num_syms: 0x%08x\n",
               table, table + num * 4, num);
    return 0;
}

static int correct_addresses_or_offsets_x86_after_tokens(kallsym_t *info, char *img, int32_t imglen)
{
    if (info->arch != X86_64 && info->arch != X86) return -1;
    if (!info->is_64) return -1;
    if (!info->kallsyms_names_offset || !info->kallsyms_markers_offset) return -1;
    if (info->kallsyms_names_offset >= info->kallsyms_markers_offset) return -1;
    if (info->banner_num < 1) return -1;
    tools_logi("x86 after-tokens: scanning for constant-bias offsets table\n");

    /* Walk the names table once: count symbols, record linux_banner and
     * kallsyms_names indices. */
    int32_t pos = info->kallsyms_names_offset;
    int32_t num = 0;
    int32_t banner_idx = -1;
    int32_t names_idx = -1;
    char symbol[KSYM_SYMBOL_LEN] = { 0 };
    while (pos < info->kallsyms_markers_offset) {
        memset(symbol, 0, sizeof(symbol));
        if (decompress_symbol_name(info, img, &pos, NULL, symbol)) {
            /* Some builds pad the end of the names table with zeros up to
             * the markers table; tolerate a short all-zero tail. */
            int32_t q = pos;
            int allzero = 1;
            for (; q < info->kallsyms_markers_offset; q++)
                if ((uint8_t)img[q]) { allzero = 0; break; }
            if (num > 1000 && allzero) { pos = info->kallsyms_markers_offset; break; }
            return -1;
        }
        if (banner_idx < 0 && !strcmp(symbol, "linux_banner")) banner_idx = num;
        if (names_idx < 0 && !strcmp(symbol, "kallsyms_names")) names_idx = num;
        num++;
    }
    if (pos > info->kallsyms_markers_offset || num < 1000) return -1;
    if (banner_idx < 0 || names_idx < 0) return -1;
    tools_logi("x86 after-tokens: num=%d banner_idx=%d names_idx=%d\n", num, banner_idx, names_idx);

    int32_t elem = 4;
    int32_t d = names_idx - banner_idx;
    int32_t best_P = -1, best_E = 0, best_b = -1, best_end = 0;
    /* Required entry difference: names_flat - banner_flat (mod 2^32). */
    for (int b = 0; b < info->banner_num; b++) {
        int32_t tgt = info->linux_banner_offset[b];
        int32_t names_flat = info->kallsyms_names_offset;
        int32_t dn = (int32_t)((uint32_t)names_flat - (uint32_t)tgt);
        /* Scan every 4-aligned P for entry[P+banner_idx] and entry[P+names_idx]
         * differing by dn. */
        for (int32_t P = 0x1000; P + (int32_t)num * elem <= imglen; P += elem) {
            int32_t v = (int32_t)int_unpack(img + P + banner_idx * elem, elem, info->is_be);
            int32_t w = (int32_t)int_unpack(img + P + names_idx * elem, elem, info->is_be);
            if ((int32_t)((uint32_t)w - (uint32_t)v) != dn) continue;
            /* kallsyms names are sorted by address, so the offsets entries at
             * the matching indices must be non-decreasing across the table;
             * random data that happens to match the banner/names delta is not
             * the real table. */
            {
                /* Entries must be non-decreasing (names are sorted by address)
                 * and decode into the flat image under bias E; require both.
                 * Sample first (cheap), then verify fully below. */
                int mono = 1;
                int32_t prev = INT32_MIN;
                int32_t okc = 0, sampled = 0;
                for (int32_t k = 0; k < num; k += 61) {
                    int32_t x = (int32_t)int_unpack(img + P + k * elem, elem, info->is_be);
                    if (x < prev) { mono = 0; break; }
                    prev = x;
                    sampled++;
                }
                if (!mono) continue;
            }
            int32_t E = (int32_t)((uint32_t)tgt - (uint32_t)v);
            /* Full validation pass: monotonic and in-range for all entries. */
            {
                int mono = 1;
                int32_t prev = INT32_MIN;
                int32_t okc = 0;
                for (int32_t k = 0; k < num; k++) {
                    int32_t x = (int32_t)int_unpack(img + P + k * elem, elem, info->is_be);
                    if (x < prev) { mono = 0; break; }
                    prev = x;
                    uint32_t f = (uint32_t)((uint32_t)x + (uint32_t)E);
                    if (f <= (uint32_t)imglen) okc++;
                }
                if (!mono || okc * 100 < num * 97) continue;
            }
            int32_t sk_off = -1;
            {
                char sk[KSYM_SYMBOL_LEN] = { 0 };
                int32_t p2 = info->kallsyms_names_offset;
                for (int32_t k = 0; k < num; k++) {
                    memset(sk, 0, sizeof(sk));
                    if (decompress_symbol_name(info, img, &p2, NULL, sk)) break;
                    if (!strcmp(sk, "start_kernel")) {
                        int32_t x = (int32_t)int_unpack(img + P + k * elem, elem, info->is_be);
                        sk_off = (int32_t)((uint32_t)x + (uint32_t)E);
                        break;
                    }
                }
            }
            /* Strong hook check: the slot must be a real start_kernel prologue.
             * For an e8 call, the call target must decode (under the same bias E)
             * to a symbol entry, i.e. land inside the flat image; NOP5 and
             * endbr64+NOP are accepted as-is. */
            int hookable = 0;
            if (sk_off >= 0 && sk_off + 16 <= imglen) {
                const uint8_t *c = (const uint8_t *)img + sk_off;
                static const uint8_t nop5[5] = { 0x0f, 0x1f, 0x44, 0x00, 0x00 };
                static const uint8_t endbr[4] = { 0xf3, 0x0f, 0x1e, 0xfa };
                if (!memcmp(c, nop5, 5)) hookable = 1;
                else if (!memcmp(c, endbr, 4) && !memcmp(c + 4, nop5, 5)) hookable = 1;
                else if (c[0] == 0xe8 || (c[0] == endbr[0] && !memcmp(c, endbr, 4) && c[4] == 0xe8)) {
                    int site = (c[0] == 0xe8) ? 0 : 4;
                    int32_t rel = (int32_t)int_unpack(img + sk_off + site + 1, 4, info->is_be);
                    int32_t target = sk_off + site + 5 + rel;
                    if (target >= 0 && target < imglen) hookable = 1;
                } else {
                    /* find __fentry__ index */
                    char fsym[KSYM_SYMBOL_LEN] = { 0 };
                    int32_t p3 = info->kallsyms_names_offset;
                    int32_t f_idx = -1;
                    for (int32_t k = 0; k < num; k++) {
                        memset(fsym, 0, sizeof(fsym));
                        if (decompress_symbol_name(info, img, &p3, NULL, fsym)) break;
                        if (!strcmp(fsym, "__fentry__")) { f_idx = k; break; }
                    }
                    if (f_idx >= 0) {
                        int32_t fx = (int32_t)int_unpack(img + P + f_idx * elem, elem, info->is_be);
                        int32_t fe = (int32_t)((uint32_t)fx + (uint32_t)E);
                        int32_t site = -1;
                        if (!memcmp(c, endbr, 4) && c[4] == 0xe8) site = 4;
                        else if (c[0] == 0xe8) site = 0;
                        if (site >= 0) {
                            int32_t rel = (int32_t)int_unpack(img + sk_off + site + 1, 4, info->is_be);
                            int32_t target = sk_off + site + 5 + rel;
                            if (target == fe) hookable = 1;
                        }
                    }
                }
            }
            /* Always record the first structurally-valid candidate as the
             * fallback; keep scanning so a hookable candidate wins. */
            if (best_P < 0) {
                best_P = P; best_E = E; best_b = b; best_end = P + num * elem;
                tools_logi("x86 after-tokens candidate [0x%08x, 0x%08x) bias: 0x%08x (fallback)\n",
                           P, best_end, (uint32_t)E);
            }
            if (!hookable) continue;
            int32_t end = P + num * elem;
            info->has_relative_base = 1;
            info->kallsyms_num_syms = num;
            info->kallsyms_num_syms_offset = info->kallsyms_names_offset - 4;
            info->kallsyms_offsets_offset = P;
            info->_approx_addresses_or_offsets_offset = P;
            info->_approx_addresses_or_offsets_end = end;
            info->_approx_addresses_or_offsets_num = num;
            info->kallsyms_relative_base = 0xffffffff81000000ull;
            info->kernel_base = 0xffffffff81000000ull;
            info->symbol_banner_idx = b;
            info->is_kallsysms_all_yes = 1;
            info->x86_offsets_bias = E;
            if (hookable) {
                tools_logi("x86 after-tokens kallsyms_offsets: [0x%08x, 0x%08x) num_syms: 0x%08x bias: 0x%08x (hookable)\n",
                           P, end, num, (uint32_t)E);
                return 0;
            }
            continue;
        }
    }
    if (best_P >= 0) {
        info->has_relative_base = 1;
        info->kallsyms_num_syms = num;
        info->kallsyms_num_syms_offset = info->kallsyms_names_offset - 4;
        info->kallsyms_offsets_offset = best_P;
        info->_approx_addresses_or_offsets_offset = best_P;
        info->_approx_addresses_or_offsets_end = best_end;
        info->_approx_addresses_or_offsets_num = num;
        info->kallsyms_relative_base = 0xffffffff81000000ull;
        info->kernel_base = 0xffffffff81000000ull;
        info->symbol_banner_idx = best_b;
        info->is_kallsysms_all_yes = 1;
        info->x86_offsets_bias = best_E;
        tools_logi("x86 after-tokens kallsyms_offsets: [0x%08x, 0x%08x) num_syms: 0x%08x bias: 0x%08x\n",
                   best_P, best_end, num, (uint32_t)best_E);
        return 0;
    }
    return -1;
}

static int correct_addresses_or_offsets(kallsym_t *info, char *img, int32_t imglen)
{
    int rc = 0;
    if (info->arch == X86_64 || info->arch == X86) {
        /* Modern self-relative layout (kernel 6.1+): anchored on the banner and
         * kallsyms_names symbols, so it is tried first — it is exact where it
         * applies and it explains every entry, including negative ones. */
        rc = correct_addresses_or_offsets_x86_self_relative(info, img, imglen);
        if (rc) rc = correct_addresses_or_offsets_x86_absolute_percpu(info, img, imglen);
    }
#if 1
    if (rc) {
        rc = correct_addresses_or_offsets_by_banner(info, img, imglen);
        info->is_kallsysms_all_yes = 1;
    }
#endif
    if (rc && (info->arch == X86_64 || info->arch == X86)) {
        /* The banner locator relies on the approximate table scan, which can
         * lock onto a false positive on x86; derive the layout from the
         * names/markers tables instead. */
        rc = correct_addresses_or_offsets_x86_derived(info, img, imglen);
    }
    if (rc && (info->arch == X86_64 || info->arch == X86)) {
        /* Distro layout with kallsyms_offsets after kallsyms_token_index. */
        rc = correct_addresses_or_offsets_x86_after_tokens(info, img, imglen);
    }
    if (rc) {
        info->is_kallsysms_all_yes = 0;
        tools_logw("no linux_banner, CONFIG_KALLSYMS_ALL=n\n");
    }
    if (rc) rc = correct_addresses_or_offsets_by_vectors(info, img, imglen);
    if (rc) return rc;

    int32_t elem_size = info->has_relative_base ? get_offsets_elem_size(info) : get_addresses_elem_size(info);
    int32_t start = info->has_relative_base ? info->kallsyms_offsets_offset : info->kallsyms_addresses_offset;
    int32_t coverage = (info->_approx_addresses_or_offsets_end - start) / elem_size;
    if (coverage < info->kallsyms_num_syms) {
        tools_logw("resolved symbol table only covers 0x%08x entries, but names table has 0x%08x entries\n",
                   coverage, info->kallsyms_num_syms);
        return -1;
    }
    return rc;
}

void init_arm64_kallsym_t(kallsym_t *info)
{
    memset(info, 0, sizeof(kallsym_t));
    info->is_64 = 1;
    info->asm_long_size = 4;
    info->asm_PTR_size = 8;
    info->try_relo = 1;
}

void init_not_tested_arch_kallsym_t(kallsym_t *info, int32_t is_64)
{
    memset(info, 0, sizeof(kallsym_t));
    info->is_64 = is_64;
    info->asm_long_size = 4;
    info->asm_PTR_size = 4;
    info->try_relo = 0;
    if (is_64) info->asm_PTR_size = 8;
}

static int retry_relo(kallsym_t *info, char *img, int32_t imglen)
{
    int rc = -1;
    /* try_find_arm64_relo_table only applies to ARM64 vendor kernels with
     * relocation tables; on x86 the "relocations" it finds are coincidental
     * data patterns that corrupt the image in-place. Skip it for non-ARM64. */
    static int32_t (*funcs_arm64[])(kallsym_t *, char *, int32_t) = {
        try_find_arm64_relo_table,   find_markers, find_approx_addresses_or_offset, find_names, find_num_syms,
        correct_addresses_or_offsets
    };
    static int32_t (*funcs_generic[])(kallsym_t *, char *, int32_t) = {
        find_markers, find_approx_addresses_or_offset, find_names, find_num_syms,
        correct_addresses_or_offsets
    };
    static int32_t (*funcs_x86[])(kallsym_t *, char *, int32_t) = {
        find_markers, find_names, correct_addresses_or_offsets_x86_self_relative,
        correct_addresses_or_offsets_x86_absolute_percpu, correct_addresses_or_offsets_x86_derived,
        correct_addresses_or_offsets_x86_after_tokens, correct_addresses_or_offsets
    };
    int32_t (**funcs)(kallsym_t *, char *, int32_t);
    int nfuncs;
    if (info->arch == ARM64) {
        funcs = funcs_arm64;
        nfuncs = (int)(sizeof(funcs_arm64) / sizeof(funcs_arm64[0]));
    } else if (info->arch == X86_64 || info->arch == X86) {
        /* On x86 the approximate offsets scan is unreliable (false-positive
         * absolute-address tables, percpu-encoded entries); go straight from
         * markers+names to a derived relative-base layout. */
        funcs = funcs_x86;
        nfuncs = (int)(sizeof(funcs_x86) / sizeof(funcs_x86[0]));
    } else {
        funcs = funcs_generic;
        nfuncs = (int)(sizeof(funcs_generic) / sizeof(funcs_generic[0]));
    }

    for (int i = 0; i < nfuncs; i++) {
        /* Once a step has committed the layout, later steps must not clobber
         * it — in particular the after-tokens heuristic must not replace a
         * verified self-relative table. */
        if (info->x86_offsets_indexed || info->kallsyms_offsets_offset) break;
        if ((rc = funcs[i](info, img, imglen))) {
            /* These two layouts have different encodings. Failure of one is
             * expected on the other, so try both before older heuristics. */
            if ((info->arch == X86_64 || info->arch == X86) &&
                (funcs[i] == correct_addresses_or_offsets_x86_self_relative ||
                 funcs[i] == correct_addresses_or_offsets_x86_absolute_percpu)) {
                rc = 0;
                continue;
            }
            break;
        }
        tools_logi("[chain] step %d/%d ok\n", i, nfuncs);
    }
    /* x86: when the pipeline reached the end without success, retry the
     * after-tokens locator directly (it only needs markers+names+banner,
     * all of which are already populated by now). */
    if (rc && !info->x86_offsets_indexed && (info->arch == X86_64 || info->arch == X86) && info->is_64) {
        rc = correct_addresses_or_offsets_x86_after_tokens(info, img, imglen);
    }

    return rc;
}

/*
R kallsyms_offsets
R kallsyms_relative_base
R kallsyms_num_syms
R kallsyms_names
R kallsyms_markers
R kallsyms_token_table
R kallsyms_token_index
*/
int analyze_kallsym_info(kallsym_t *info, char *img, int32_t imglen, enum arch_type arch, int32_t is_64)
{
    memset(info, 0, sizeof(kallsym_t));
    info->arch = arch;
    info->is_64 = is_64;
    info->asm_long_size = 4;
    info->asm_PTR_size = 4;
    if (arch == ARM64) info->try_relo = 1;
    if (is_64) info->asm_PTR_size = 8;

    int rc = -1;
    static int32_t (*base_funcs[])(kallsym_t *, char *, int32_t, void *) = {
        find_linux_banner,
        find_token_table,
        find_token_index,
    };
    for (int i = 0; i < (int)(sizeof(base_funcs) / sizeof(base_funcs[0])); i++) {
        if ((rc = base_funcs[i](info, img, imglen, NULL))) return rc;
    }

    kallsym_t raw_layout = *info;
    int raw_layout_ready = 0;
    if (!find_markers(&raw_layout, img, imglen) && !find_names(&raw_layout, img, imglen)) {
        raw_layout_ready = 1;
    }

    char *copied_img = (char *)malloc(imglen);
    memcpy(copied_img, img, imglen);

    // 1st
    rc = retry_relo(info, copied_img, imglen);
    if (!rc) goto out;
    if (raw_layout_ready && !info->x86_offsets_indexed) {
        memcpy(copied_img, img, imglen);
        *info = raw_layout;
        rc = try_find_arm64_relo_table(info, copied_img, imglen);
        if (!rc) {
            int32_t restore_start = info->kallsyms_names_offset;
            int32_t restore_end = info->kallsyms_token_index_offset + KSYM_TOKEN_NUMS * 2;
            if (restore_start < 0) restore_start = 0;
            if (restore_end > imglen) restore_end = imglen;
            if (restore_start < restore_end) {
                memcpy(copied_img + restore_start, img + restore_start, restore_end - restore_start);
            }

            rc = find_approx_addresses_or_offset(info, copied_img, imglen);
            if (!rc) rc = find_num_syms(info, copied_img, imglen);
            if (!rc) rc = correct_addresses_or_offsets(info, copied_img, imglen);
            if (!rc) goto out;
        }
    }

    // 2nd
    if (!info->try_relo && !info->x86_offsets_indexed) {
        memcpy(copied_img, img, imglen);
        rc = retry_relo(info, copied_img, imglen);
        if (!rc) goto out;
    }

    // 3rd
    if (info->kernel_base != ELF64_KERNEL_MIN_VA && !info->x86_offsets_indexed) {
        info->kernel_base = ELF64_KERNEL_MIN_VA;
        memcpy(copied_img, img, imglen);
        rc = retry_relo(info, copied_img, imglen);
    }

    /* 32-bit x86 kernels link at 0xc0000000, not the 64-bit
       ELF64_KERNEL_MIN_VA, so retry with the i386 PAGE_OFFSET base when the
       absolute-address scan above could not pin a base. */
    if (rc && !info->x86_offsets_indexed && arch == X86 && !is_64) {
        info->kernel_base = 0xc0000000;
        memcpy(copied_img, img, imglen);
        rc = retry_relo(info, copied_img, imglen);
    }

out:
    memcpy(img, copied_img, imglen);
    free(copied_img);
    return rc;
}

int32_t get_symbol_index_offset(kallsym_t *info, char *img, int32_t index)
{
    int32_t elem_size;
    int32_t pos;
    if (info->has_relative_base) {
        elem_size = get_offsets_elem_size(info);
        pos = info->kallsyms_offsets_offset;
    } else {
        elem_size = get_addresses_elem_size(info);
        pos = info->kallsyms_addresses_offset;
    }
    if (info->has_relative_base) return decode_relative_symbol_offset(info, img + pos + index * elem_size, index);
    uint64_t target = uint_unpack(img + pos + index * elem_size, elem_size, info->is_be);
    return (int32_t)(target - info->kernel_base);
}

int is_symbol_exists(kallsym_t *info, char *img, const char *symbol)
{
    char decomp[KSYM_SYMBOL_LEN] = { '\0' };
    char type = 0;
    int32_t pos = info->kallsyms_names_offset;

    for (int32_t i = 0; i < info->kallsyms_num_syms; i++) {
        memset(decomp, 0, sizeof(decomp));
        if (decompress_symbol_name(info, img, &pos, &type, decomp)) return 0;
        if (!strcmp(decomp, symbol)) return 1;
    }
    return 0;
}

int get_symbol_offset_and_size(kallsym_t *info, char *img, char *symbol, int32_t *size)
{
    char decomp[KSYM_SYMBOL_LEN] = { '\0' };
    char type = 0;
    *size = 0;
    char **tokens = info->kallsyms_token_table;
    int32_t pos = info->kallsyms_names_offset;
    for (int32_t i = 0; i < info->kallsyms_num_syms; i++) {
        memset(decomp, 0, sizeof(decomp));
        decompress_symbol_name(info, img, &pos, &type, decomp);
        if (!strcmp(decomp, symbol)) {
            int32_t offset = get_symbol_index_offset(info, img, i);
            int32_t next_offset = offset;
            for (int32_t j = i + 1; j < info->kallsyms_num_syms; j++) {
                next_offset = get_symbol_index_offset(info, img, j);
                if (next_offset != offset) {
                    *size = next_offset - offset;
                    break;
                }
            }
            tools_logi("%s: type: %c, offset: 0x%08x, size: 0x%x\n", symbol, type, offset, *size);
            return offset;
        }
    }
    tools_logw("no symbol: %s\n", symbol);
    return -1;
}

int get_symbol_offset(kallsym_t *info, char *img, char *symbol)
{
    char decomp[KSYM_SYMBOL_LEN] = { '\0' };
    char type = 0;
    char **tokens = info->kallsyms_token_table;
    int32_t pos = info->kallsyms_names_offset;
    for (int32_t i = 0; i < info->kallsyms_num_syms; i++) {
        memset(decomp, 0, sizeof(decomp));
        decompress_symbol_name(info, img, &pos, &type, decomp);
        if (!strcmp(decomp, symbol)) {
            int32_t offset = get_symbol_index_offset(info, img, i);
            tools_logi("%s: type: %c, offset: 0x%08x\n", symbol, type, offset);
            return offset;
        }
    }
    tools_logw("no symbol: %s\n", symbol);
    return -1;
}

int dump_all_symbols(kallsym_t *info, char *img)
{
    char symbol[KSYM_SYMBOL_LEN] = { '\0' };
    char type = 0;
    char **tokens = info->kallsyms_token_table;
    int32_t pos = info->kallsyms_names_offset;
    for (int32_t i = 0; i < info->kallsyms_num_syms; i++) {
        memset(symbol, 0, sizeof(symbol));
        decompress_symbol_name(info, img, &pos, &type, symbol);
        int32_t offset = get_symbol_index_offset(info, img, i);
        fprintf(stdout, "0x%08x %c %s\n", offset, type, symbol);
    }
    return 0;
}
int decompress_data(const unsigned char *compressed_data, size_t compressed_size)
{
    FILE *temp = fopen("temp.gz", "wb");
    if (!temp) {
        fprintf(stderr, "Failed to create temp file\n");
        return -1;
    }

    fwrite(compressed_data, 1, compressed_size, temp);
    fclose(temp);

    gzFile gz = gzopen("temp.gz", "rb");
    if (!gz) {
        fprintf(stderr, "Failed to open temp file for decompression\n");
        return -1;
    }

    char buffer[1024];
    int bytes_read;
    while ((bytes_read = gzread(gz, buffer, sizeof(buffer))) > 0) {
        fwrite(buffer, 1, bytes_read, stdout);
    }

    gzclose(gz);
    return 0;
}

int dump_all_ikconfig(char *img, int32_t imglen)
{
    size_t kcfg_start = 0;
    size_t kcfg_bytes = 0;
    int rc = find_ikconfig_blob(img, imglen, &kcfg_start, &kcfg_bytes);
    if (rc) {
        fprintf(stderr, "Cannot find kernel config blob, rc=%d.\n", rc);
        return 1;
    }

    printf("Kernel config start: %zu, bytes: %zu\n", kcfg_start, kcfg_bytes);

    unsigned char *extracted_data = (unsigned char *)malloc(kcfg_bytes);
    if (!extracted_data) {
        fprintf(stderr, "Memory allocation for extracted data failed.\n");
        return 1;
    }

    memcpy(extracted_data, img + kcfg_start, kcfg_bytes);

    int ret = decompress_data(extracted_data, kcfg_bytes);

    free(extracted_data);

    return 0;
}

int extract_ikconfig(char *img, int32_t imglen, char **out, int32_t *outlen)
{
    size_t kcfg_start = 0;
    size_t kcfg_bytes = 0;
    int rc = find_ikconfig_blob(img, imglen, &kcfg_start, &kcfg_bytes);
    if (rc) return rc;

    uint64_t cap = 256 * 1024;
    uint8_t *buf = NULL;
    int ret = Z_BUF_ERROR;

    while (cap <= 4 * 1024 * 1024) {
        buf = malloc(cap + 1);
        if (!buf) return -100;

        z_stream strm = { 0 };
        strm.next_in = (Bytef *)(img + kcfg_start);
        strm.avail_in = (uInt)kcfg_bytes;
        strm.next_out = buf;
        strm.avail_out = (uInt)cap;

        if (inflateInit2(&strm, 16 + MAX_WBITS) != Z_OK) {
            free(buf);
            return -101;
        }

        ret = inflate(&strm, Z_FINISH);
        if (ret == Z_STREAM_END) {
            cap = strm.total_out;
            inflateEnd(&strm);
            break;
        }

        inflateEnd(&strm);
        free(buf);
        buf = NULL;

        if (ret != Z_BUF_ERROR) return ret;
        cap *= 2;
    }

    if (!buf) return ret;

    buf[cap] = '\0';
    *outlen = (int32_t)align_ceil((int32_t)cap + 1, EXTRA_ALIGN);
    char *aligned = calloc(1, *outlen);
    if (!aligned) {
        free(buf);
        return -102;
    }
    memcpy(aligned, buf, cap + 1);
    free(buf);

    *out = aligned;
    return 0;
}

int on_each_symbol(kallsym_t *info, char *img, void *userdata,
                   int32_t (*fn)(int32_t index, char type, const char *symbol, int32_t offset, void *userdata))
{
    char symbol[KSYM_SYMBOL_LEN] = { '\0' };
    char type = 0;
    char **tokens = info->kallsyms_token_table;
    int32_t pos = info->kallsyms_names_offset;
    for (int32_t i = 0; i < info->kallsyms_num_syms; i++) {
        memset(symbol, 0, sizeof(symbol));
        decompress_symbol_name(info, img, &pos, &type, symbol);
        int32_t offset = get_symbol_index_offset(info, img, i);
        int rc = fn(i, type, symbol, offset, userdata);
        if (rc) return rc;
    }
    return 0;
}
