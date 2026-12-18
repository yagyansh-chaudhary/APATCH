/* SPDX-License-Identifier: GPL-2.0-or-later */
/* 
 * Copyright (C) 2024 bmax121. All Rights Reserved.
 */

#include <string.h>
#include <errno.h>
#include <stdlib.h>

#include "kpm.h"

static char *next_string(char *string, uint64_t *secsize)
{
    while (string[0]) {
        string++;
        if ((*secsize)-- <= 1) return 0;
    }
    while (!string[0]) {
        string++;
        if ((*secsize)-- <= 1) return 0;
    }
    return string;
}

static char *get_next_modinfo(const struct load_info *info, const char *tag, char *prev)
{
    char *p;
    uint32_t taglen = strlen(tag);
    Elf_Shdr *infosec = &info->sechdrs[info->index.info];
    uint64_t size = infosec->sh_size;
    char *modinfo = (char *)info->hdr + infosec->sh_offset;
    if (prev) {
        size -= prev - modinfo;
        modinfo = next_string(prev, &size);
    }
    for (p = modinfo; p; p = next_string(p, &size)) {
        if (strncmp(p, tag, taglen) == 0 && p[taglen] == '=') return p + taglen + 1;
    }
    return 0;
}

static char *get_modinfo(const struct load_info *info, const char *tag)
{
    return get_next_modinfo(info, tag, 0);
}

static int find_sec(const struct load_info *info, const char *name)
{
    for (int i = 1; i < info->hdr->e_shnum; i++) {
        Elf_Shdr *shdr = &info->sechdrs[i];
        if ((shdr->sh_flags & SHF_ALLOC) && strcmp(info->secstrings + shdr->sh_name, name) == 0) return i;
    }
    return 0;
}

static void *get_sh_base(struct load_info *info, const char *secname)
{
    int idx = find_sec(info, secname);
    if (!idx) return 0;
    Elf_Shdr *infosec = &info->sechdrs[idx];
    void *addr = (void *)info->hdr + infosec->sh_offset;
    return addr;
}

static uint64_t get_sh_size(struct load_info *info, const char *secname)
{
    int idx = find_sec(info, secname);
    if (!idx) return 0;
    Elf_Shdr *infosec = &info->sechdrs[idx];
    return infosec->sh_entsize;
}

/* Architecture check supporting arm64, x86_64 and 32-bit x86 (i386) */
static bool kpm_elf_check_arch(Elf_Ehdr *hdr)
{
    return hdr->e_machine == EM_AARCH64 || hdr->e_machine == EM_X86_64 || hdr->e_machine == EM_386;
}

/* 32-bit (i386) KPM variant: the ELF structures are Elf32, so walk the
   section headers with Elf32_Shdr instead of the Elf64 aliases from kpm.h. */
static int get_kpm_info_32(const char *kpm, int len, kpm_info_t *out_info)
{
    Elf32_Ehdr *hdr = (Elf32_Ehdr *)kpm;
    if (len <= (int)sizeof(*hdr)) return -ENOEXEC;
    if (memcmp(hdr->e_ident, ELFMAG, SELFMAG) || hdr->e_type != ET_REL || hdr->e_machine != EM_386 ||
        hdr->e_ident[EI_CLASS] != ELFCLASS32 || hdr->e_shentsize != sizeof(Elf32_Shdr))
        return -ENOEXEC;
    if (hdr->e_shoff >= (Elf32_Off)len ||
        (uint64_t)hdr->e_shnum * sizeof(Elf32_Shdr) > (uint64_t)len - hdr->e_shoff)
        return -ENOEXEC;
    if (hdr->e_shstrndx >= hdr->e_shnum) return -ENOEXEC;

    Elf32_Shdr *sechdrs = (Elf32_Shdr *)(kpm + hdr->e_shoff);
    Elf32_Shdr *strtab_hdr = &sechdrs[hdr->e_shstrndx];
    if (strtab_hdr->sh_offset >= (Elf32_Off)len ||
        strtab_hdr->sh_size > (Elf32_Off)len - strtab_hdr->sh_offset)
        return -ENOEXEC;
    const char *secstrings = kpm + strtab_hdr->sh_offset;

    int info_idx = 0;
    for (int i = 1; i < hdr->e_shnum; i++) {
        Elf32_Shdr *shdr = &sechdrs[i];
        if (shdr->sh_type != SHT_NOBITS && (uint64_t)shdr->sh_offset + shdr->sh_size > (uint64_t)len)
            return -ENOEXEC;
        if ((shdr->sh_flags & SHF_ALLOC) && shdr->sh_name < strtab_hdr->sh_size &&
            !strcmp(secstrings + shdr->sh_name, ".kpm.info")) {
            info_idx = i;
            break;
        }
    }
    if (!info_idx) {
        tools_loge("no .kpm.info section\n");
        return -ENOEXEC;
    }

    Elf32_Shdr *infosec = &sechdrs[info_idx];
    if (infosec->sh_offset >= (Elf32_Off)len || infosec->sh_size > (Elf32_Off)len - infosec->sh_offset)
        return -ENOEXEC;
    const char *modinfo = kpm + infosec->sh_offset;
    uint64_t size = infosec->sh_size;

    static const char *tags[5] = { "name", "version", "license", "author", "description" };
    const char **outs[5] = { &out_info->name, &out_info->version, &out_info->license, &out_info->author,
                             &out_info->description };
    for (int t = 0; t < 5; t++) {
        const char *p = modinfo;
        uint64_t left = size;
        const char *tag = tags[t];
        size_t taglen = strlen(tag);
        while (left > 0) {
            /* Check the current bounded string before advancing. The first
               record begins at offset zero and must not be skipped. */
            size_t current_len = strnlen(p, left);
            if (current_len == left) break; /* unterminated metadata */
            if (current_len > taglen && !strncmp(p, tag, taglen) && p[taglen] == '=') {
                *outs[t] = p + taglen + 1;
                break;
            }
            size_t advance = current_len + 1;
            p += advance;
            left -= advance;
        }
    }
    return 0;
}

int get_kpm_info(const char *kpm, int len, kpm_info_t *out_info)
{
    if (len > 5 && !memcmp(kpm, ELFMAG, SELFMAG) && kpm[EI_CLASS] == ELFCLASS32 && kpm[EI_DATA] == ELFDATA2LSB)
        return get_kpm_info_32(kpm, len, out_info);

    struct load_info load_info = { .len = len, .hdr = (Elf_Ehdr *)kpm };
    struct load_info *info = &load_info;

    // header check
    if (info->len <= sizeof(*(info->hdr))) return -ENOEXEC;
    if (memcmp(info->hdr->e_ident, ELFMAG, SELFMAG) || info->hdr->e_type != ET_REL || !kpm_elf_check_arch(info->hdr) ||
        info->hdr->e_shentsize != sizeof(Elf_Shdr))
        return -ENOEXEC;
    if (info->hdr->e_shoff >= info->len || (info->hdr->e_shnum * sizeof(Elf_Shdr) > info->len - info->hdr->e_shoff))
        return -ENOEXEC;

    info->sechdrs = (void *)info->hdr + info->hdr->e_shoff;
    info->secstrings = (void *)info->hdr + info->sechdrs[info->hdr->e_shstrndx].sh_offset;
    info->sechdrs[0].sh_addr = 0;
    for (int i = 1; i < info->hdr->e_shnum; i++) {
        Elf_Shdr *shdr = &info->sechdrs[i];
        if (shdr->sh_type != SHT_NOBITS && info->len < shdr->sh_offset + shdr->sh_size) {
            return -ENOEXEC;
        }
        shdr->sh_addr = (size_t)info->hdr + shdr->sh_offset;
    }
    info->index.info = find_sec(info, ".kpm.info");
    if (!info->index.info) {
        tools_loge("no .kpm.info section\n");
        return -ENOEXEC;
    }
    info->info.base = get_sh_base(info, ".kpm.info");
    info->info.size = get_sh_size(info, ".kpm.info");

    out_info->name = get_modinfo(info, "name");
    out_info->version = get_modinfo(info, "version");
    out_info->license = get_modinfo(info, "license");
    out_info->author = get_modinfo(info, "author");
    out_info->description = get_modinfo(info, "description");

    return 0;
}

void print_kpm_info(kpm_info_t *info)
{
    fprintf(stdout, "name=%s\n", info->name);
    fprintf(stdout, "version=%s\n", info->version);
    fprintf(stdout, "license=%s\n", info->license);
    fprintf(stdout, "author=%s\n", info->author);
    fprintf(stdout, "description=%s\n", info->description);
}

int print_kpm_info_path(const char *kpm_path)
{
    char *img;
    int len = 0;
    read_file(kpm_path, &img, &len);
    fprintf(stdout, INFO_EXTRA_KPM_SESSION "\n");
    kpm_info_t kpm_info = { 0 };
    int rc = get_kpm_info(img, len, &kpm_info);
    if (!rc) {
        print_kpm_info(&kpm_info);
    }
    free(img);
    return rc;
}
