/* SPDX-License-Identifier: GPL-2.0-or-later */
/* 
 * Copyright (C) 2023 bmax121. All Rights Reserved.
 */

#include <uapi/asm-generic/errno.h>
#include <pgtable_x86_32.h>
#include <kpmalloc.h>
#include <kputils.h>
#include <linux/err.h>
#include <linux/string.h>
#include <symbol.h>
#include <kallsyms.h>
#include <cache.h>
#include <common.h>
#include <linux/fs.h>
#include <uapi/linux/fs.h>
#include <hotpatch.h>
#include <linux/list.h>
#include <linux/kernel.h>
#include <linux/spinlock.h>
#include <linux/slab.h>
#include <linux/vmalloc.h>
#include <linux/rcupdate.h>
#include <linux/rculist.h>

#include "module.h"
#include "relo.h"

#define SZ_128M 0x08000000

#define ALIGN_MASK(x, mask) (((x) + (mask)) & ~(mask))
#define ALIGN(x, a) ALIGN_MASK(x, (typeof(x))(a)-1)

#define PAGE_SIZE_X86_32 4096
#define align(X) ALIGN(X, PAGE_SIZE_X86_32)

#ifdef CONFIG_X86_64
#define elf_check_arch(x) ((x)->e_machine == EM_X86_64)
#elif defined(CONFIG_X86_32)
#define elf_check_arch(x) ((x)->e_machine == EM_386)
#else
#define elf_check_arch(x) ((x)->e_machine == EM_AARCH64)
#endif
static void set_load_error(struct load_info *info, const char *message)
{
    if (!info || !message) return;
    snprintf(info->info.error_msg, sizeof(info->info.error_msg), "%s", message);
}

static const char *load_error(const struct load_info *info, const char *fallback)
{
    if (info && info->info.error_msg[0]) return info->info.error_msg;
    return fallback;
}

static bool kpm_load_result_enabled(void __user *reserved)
{
    if (!reserved) return false;

    struct kpm_load_result *result = memdup_user(reserved, sizeof(*result));
    if (!result || IS_ERR(result)) return false;

    bool enabled = result->magic == KPM_LOAD_RESULT_MAGIC && result->size >= sizeof(*result);
    kvfree(result);
    return enabled;
}

static void set_kpm_load_result(void __user *reserved, long code, const char *message)
{
    if (!kpm_load_result_enabled(reserved)) return;

    struct kpm_load_result result;
    memset(&result, 0, sizeof(result));
    result.magic = KPM_LOAD_RESULT_MAGIC;
    result.size = sizeof(result);
    result.code = code;
    if (message) snprintf(result.message, sizeof(result.message), "%s", message);
    compat_copy_to_user(reserved, &result, sizeof(result));
}

static bool string_is_terminated(const char *string, unsigned long size)
{
    for (unsigned long i = 0; i < size; i++) {
        if (!string[i]) return true;
    }
    return false;
}

/* Update size with this section: return offset. */
static long get_offset(struct module *mod, unsigned int *size, Elf32_Shdr *sechdr, unsigned int section)
{
    long ret = ALIGN(*size, sechdr->sh_addralign ?: 1);
    *size = ret + sechdr->sh_size;
    return ret;
}

static char *get_modinfo(const struct load_info *info, const char *tag)
{
    Elf32_Shdr *infosec = &info->sechdrs[info->index.info];
    char *modinfo = (char *)info->hdr + infosec->sh_offset;
    unsigned long taglen = strlen(tag);
    unsigned long offset = 0;

    while (offset < infosec->sh_size) {
        char *entry = modinfo + offset;
        unsigned long remaining = infosec->sh_size - offset;
        unsigned long len = 0;

        while (len < remaining && entry[len]) len++;
        if (len == remaining) return 0;
        if (len > taglen && !strncmp(entry, tag, taglen) && entry[taglen] == '=') return entry + taglen + 1;
        offset += len + 1;
    }
    return 0;
}

static int find_sec(const struct load_info *info, const char *name)
{
    for (int i = 1; i < info->hdr->e_shnum; i++) {
        Elf32_Shdr *shdr = &info->sechdrs[i];
        if ((shdr->sh_flags & SHF_ALLOC) && strcmp(info->secstrings + shdr->sh_name, name) == 0) return i;
    }
    return 0;
}

static void *get_sh_base(struct load_info *info, const char *secname)
{
    int idx = find_sec(info, secname);
    if (!idx) return 0;
    Elf32_Shdr *infosec = &info->sechdrs[idx];
    void *addr = (void *)info->hdr + infosec->sh_offset;
    return addr;
}

static unsigned long get_sh_size(struct load_info *info, const char *secname)
{
    int idx = find_sec(info, secname);
    if (!idx) return 0;
    Elf32_Shdr *infosec = &info->sechdrs[idx];
    return infosec->sh_size;
}
static void layout_sections(struct module *mod, struct load_info *info)
{
    static unsigned long const masks[][2] = {
        /* NOTE: all executable code must be the first section in this array; otherwise modify the text_size finder in the two loops below */
        { SHF_EXECINSTR | SHF_ALLOC, 0 },
        { SHF_ALLOC, SHF_WRITE },
        { SHF_WRITE | SHF_ALLOC, 0 },
        { 0 | SHF_ALLOC, 0 }
    };

    /* sh_entsize is also the temporary final-offset slot for allocated
     * sections. Do not clobber REL/RELA entry sizes: relocation validation
     * needs the original values after layout. */
    for (int i = 0; i < info->hdr->e_shnum; i++) {
        if (info->sechdrs[i].sh_flags & SHF_ALLOC) info->sechdrs[i].sh_entsize = ~0UL;
    }

    // todo: tslf alloc all rwx and not page aligned
    for (int m = 0; m < sizeof(masks) / sizeof(masks[0]); ++m) {
        for (int i = 0; i < info->hdr->e_shnum; ++i) {
            Elf32_Shdr *s = &info->sechdrs[i];
            if ((s->sh_flags & masks[m][0]) != masks[m][0] || (s->sh_flags & masks[m][1]) || s->sh_entsize != ~0UL)
                continue;
            s->sh_entsize = get_offset(mod, &mod->size, s, i);
            // const char *sname = info->secstrings + s->sh_name;
        }
        switch (m) {
        case 0: /* executable */
            mod->size = align(mod->size);
            mod->text_size = mod->size;
            break;
        case 1: /* RO: text and ro-data */
            mod->size = align(mod->size);
            mod->ro_size = mod->size;
            break;
        case 2:
            break;
        case 3: /* whole */
            mod->size = align(mod->size);
            break;
        }
    }
}

static bool is_core_symbol(const Elf32_Sym *src, const Elf32_Shdr *sechdrs, unsigned int shnum)
{
    const Elf32_Shdr *sec;
    if (src->st_shndx == SHN_UNDEF || src->st_shndx >= shnum || !src->st_name) return false;
    sec = sechdrs + src->st_shndx;
    if (!(sec->sh_flags & SHF_ALLOC) || !(sec->sh_flags & SHF_EXECINSTR)) return false;
    return true;
}

/* Change all symbols so that st_value encodes the pointer directly. */
static int simplify_symbols(struct module *mod, struct load_info *info)
{
    Elf32_Shdr *symsec = &info->sechdrs[info->index.sym];
    Elf32_Sym *sym = (void *)symsec->sh_addr;
    unsigned long secbase;
    unsigned int i;
    int ret = 0;

    for (i = 1; i < symsec->sh_size / sizeof(Elf32_Sym); i++) {
        const char *name = info->strtab + sym[i].st_name;
        switch (sym[i].st_shndx) {
        case SHN_COMMON:
            /* This loader has no common-symbol allocation pass. Silently
             * treating st_value as an address would corrupt later relocations. */
            logke("common symbol %s is unsupported; compile with -fno-common\n", name);
            if (!info->info.error_msg[0]) set_load_error(info, "common symbols require -fno-common");
            ret = -ENOEXEC;
            break;
        case SHN_ABS:
            break;
        case SHN_UNDEF:
            /* KPMs may resolve only APatch-exported .kp.symbol entries. A raw
             * kallsyms fallback would bypass that ABI and is wrong for kfunc
             * variables, whose exported address names a function-pointer slot. */
            unsigned long addr = symbol_lookup_name(name);
            if (!addr && ELF32_ST_BIND(sym[i].st_info) != STB_WEAK) {
                logke("unknown or unexported KPM symbol: %s\n", name);
                if (!info->info.error_msg[0])
                    snprintf(info->info.error_msg, sizeof(info->info.error_msg), "unknown or unexported symbol: %s", name);
                ret = -ENOENT;
                break;
            }
            sym[i].st_value = addr;
            break;
        default:
            if (sym[i].st_shndx >= info->hdr->e_shnum) {
                ret = -ENOEXEC;
                break;
            }
            secbase = info->sechdrs[sym[i].st_shndx].sh_addr;
            if (sym[i].st_value > info->sechdrs[sym[i].st_shndx].sh_size ||
                (u64)sym[i].st_value + secbase > 0xffffffffULL) {
                logke("symbol value out of range: %s\n", name);
                ret = -ERANGE;
                break;
            }
            sym[i].st_value += secbase;
            break;
        }
    }
    return ret;
}

static int apply_relocations(struct module *mod, const struct load_info *info)
{
    for (unsigned int i = 1; i < info->hdr->e_shnum; i++) {
        Elf32_Shdr *relsec = &info->sechdrs[i];
        unsigned int target_index = relsec->sh_info;
        unsigned int entry_size;
        int rc;

        if (relsec->sh_type != SHT_REL && relsec->sh_type != SHT_RELA) continue;
        entry_size = relsec->sh_type == SHT_REL ? sizeof(Elf32_Rel) : sizeof(Elf32_Rela);

        if (!target_index || target_index >= info->hdr->e_shnum || relsec->sh_link != info->index.sym ||
            relsec->sh_entsize != entry_size || relsec->sh_size % entry_size) {
            logke("invalid relocation section %u: target %u link %u size %u entsize %u\n", i, target_index,
                  relsec->sh_link, relsec->sh_size, relsec->sh_entsize);
            return -ENOEXEC;
        }

        /* Debug and other non-allocated targets are intentionally not loaded. */
        if (!(info->sechdrs[target_index].sh_flags & SHF_ALLOC)) continue;

        if (relsec->sh_type == SHT_REL)
            rc = apply_relocate(info->sechdrs, info->strtab, info->index.sym, i, mod);
        else
            rc = apply_relocate_add(info->sechdrs, info->strtab, info->index.sym, i, mod);
        if (rc < 0) return rc;
    }
    return 0;
}

// todo: free .strtab and .symtab after relocation
static void layout_symtab(struct module *mod, struct load_info *info)
{
    Elf32_Shdr *symsect = info->sechdrs + info->index.sym;
    Elf32_Shdr *strsect = info->sechdrs + info->index.str;
    const Elf32_Sym *src;
    unsigned int i, nsrc, ndst, strtab_size = 0;

    /* Put symbol section at end of module. */
    symsect->sh_flags |= SHF_ALLOC;
    symsect->sh_entsize = get_offset(mod, &mod->size, symsect, info->index.sym);

    src = (void *)info->hdr + symsect->sh_offset;
    nsrc = symsect->sh_size / sizeof(*src);

    /* strtab always starts with a nul, so offset 0 is the empty string. */
    strtab_size = 1;
    /* Compute total space required for the core symbols' strtab. */
    for (ndst = i = 0; i < nsrc; i++) {
        if (i == 0 || is_core_symbol(src + i, info->sechdrs, info->hdr->e_shnum)) {
            strtab_size += strlen(&info->strtab[src[i].st_name]) + 1;
            ndst++;
        }
    }

    /* Append room for core symbols at end. */
    info->symoffs = ALIGN(mod->size, symsect->sh_addralign ?: 1);
    info->stroffs = mod->size = info->symoffs + ndst * sizeof(Elf32_Sym);
    mod->size += strtab_size;

    /* Put string table section at end of module. */
    strsect->sh_flags |= SHF_ALLOC;
    strsect->sh_entsize = get_offset(mod, &mod->size, strsect, info->index.str);
}

static int rewrite_section_headers(struct load_info *info)
{
    info->sechdrs[0].sh_addr = 0;
    for (int i = 1; i < info->hdr->e_shnum; i++) {
        Elf32_Shdr *shdr = &info->sechdrs[i];

        if (shdr->sh_type == SHT_NOBITS) {
            shdr->sh_addr = 0;
            continue;
        }
        /* Subtraction avoids wrapping a malicious 32-bit offset + size. */
        if (shdr->sh_offset > info->len || shdr->sh_size > info->len - shdr->sh_offset) return -ENOEXEC;

        /* Non-allocated sections still need their temporary input address for
         * string, symbol, and relocation parsing. */
        shdr->sh_addr = (size_t)info->hdr + shdr->sh_offset;
    }
    return 0;
}

static int move_module(struct module *mod, struct load_info *info)
{
    // todo:
    logki("alloc module size: %llx\n", mod->size);
    mod->start = kp_malloc_exec(mod->size);
    if (!mod->start) {
        return -ENOMEM;
    }
    memset(mod->start, 0, mod->size);

    /* Transfer each section which specifies SHF_ALLOC */
    logkd("final section addresses:\n");

    for (int i = 1; i < info->hdr->e_shnum; i++) {
        void *dest;
        Elf32_Shdr *shdr = &info->sechdrs[i];
        if (!(shdr->sh_flags & SHF_ALLOC)) continue;

        dest = mod->start + shdr->sh_entsize;
        const char *sname = info->secstrings + shdr->sh_name;

        logkd("    %s %llx %llx\n", sname, dest, shdr->sh_size);

        if (shdr->sh_type != SHT_NOBITS) memcpy(dest, (void *)shdr->sh_addr, shdr->sh_size);

        shdr->sh_addr = (unsigned long)dest;

        if (!mod->init && !strcmp(".kpm.init", sname)) mod->init = (mod_initcall_t *)dest;

        if (!strcmp(".kpm.ctl0", sname)) mod->ctl0 = (mod_ctl0call_t *)dest;
        if (!strcmp(".kpm.ctl1", sname)) mod->ctl1 = (mod_ctl1call_t *)dest;

        if (!mod->exit && !strcmp(".kpm.exit", sname)) mod->exit = (mod_exitcall_t *)dest;
        if (!mod->event && !strcmp(".kpm.event", sname)) mod->event = (mod_eventcall_t *)dest;

        if (!mod->info.base && !strcmp(".kpm.info", sname)) mod->info.base = (const char *)dest;
    }
    mod->info.name = info->info.name - info->info.base + mod->info.base;
    mod->info.version = info->info.version - info->info.base + mod->info.base;

    if (info->info.license) mod->info.license = info->info.license - info->info.base + mod->info.base;
    if (info->info.author) mod->info.author = info->info.author - info->info.base + mod->info.base;
    if (info->info.description) mod->info.description = info->info.description - info->info.base + mod->info.base;

    return 0;
}

static int setup_load_info(struct load_info *info)
{
    Elf32_Shdr *shstrsec;
    Elf32_Shdr *symsec;
    Elf32_Shdr *strsec;
    Elf32_Sym *symbols;
    int rc;

    info->sechdrs = (void *)info->hdr + info->hdr->e_shoff;
    if (!info->hdr->e_shstrndx || info->hdr->e_shstrndx >= info->hdr->e_shnum) {
        set_load_error(info, "ELF section-name string table index is invalid");
        return -ENOEXEC;
    }

    if ((rc = rewrite_section_headers(info))) {
        logke("rewrite section error\n");
        set_load_error(info, "section file ranges are invalid");
        return rc;
    }

    shstrsec = &info->sechdrs[info->hdr->e_shstrndx];
    if (shstrsec->sh_type != SHT_STRTAB || !shstrsec->sh_size) {
        set_load_error(info, "ELF section-name string table is invalid");
        return -ENOEXEC;
    }
    info->secstrings = (char *)shstrsec->sh_addr;

    for (int i = 1; i < info->hdr->e_shnum; i++) {
        Elf32_Shdr *shdr = &info->sechdrs[i];
        if (shdr->sh_name >= shstrsec->sh_size ||
            !string_is_terminated(info->secstrings + shdr->sh_name, shstrsec->sh_size - shdr->sh_name) ||
            (shdr->sh_addralign & (shdr->sh_addralign - 1))) {
            set_load_error(info, "section name or alignment is invalid");
            return -ENOEXEC;
        }
    }

    int init_index = find_sec(info, ".kpm.init");
    int exit_index = find_sec(info, ".kpm.exit");
    if (!init_index || !exit_index || info->sechdrs[init_index].sh_size < sizeof(Elf32_Addr) ||
        info->sechdrs[exit_index].sh_size < sizeof(Elf32_Addr)) {
        logke("no valid .kpm.init or .kpm.exit section\n");
        set_load_error(info, "no valid .kpm.init or .kpm.exit section");
        return -ENOEXEC;
    }

    info->index.info = find_sec(info, ".kpm.info");
    if (!info->index.info || !info->sechdrs[info->index.info].sh_size) {
        logke("no .kpm.info section\n");
        set_load_error(info, "no .kpm.info section");
        return -ENOEXEC;
    }
    info->info.base = get_sh_base(info, ".kpm.info");
    info->info.size = get_sh_size(info, ".kpm.info");

    const char *name = get_modinfo(info, "name");
    if (!name || !*name) {
        logke("module name not found\n");
        set_load_error(info, "module name not found");
        return -ENOEXEC;
    }
    info->info.name = name;
    logkd("loading module: \n");
    logkd("    name: %s\n", name);

    const char *version = get_modinfo(info, "version");
    if (!version || !*version) {
        logkd("module version not found\n");
        set_load_error(info, "module version not found");
        return -ENOEXEC;
    }
    info->info.version = version;
    logkd("    version: %s\n", version);

    const char *license = get_modinfo(info, "license");
    info->info.license = license;
    logkd("    license: %s\n", license ? license : "");

    const char *author = get_modinfo(info, "author");
    info->info.author = author;
    logkd("    author: %s\n", author ? author : "");
    const char *description = get_modinfo(info, "description");
    info->info.description = description;
    logkd("    description: %s\n", description ? description : "");

    for (int i = 1; i < info->hdr->e_shnum; i++) {
        if (info->sechdrs[i].sh_type == SHT_SYMTAB) {
            info->index.sym = i;
            break;
        }
    }
    if (!info->index.sym) {
        logkd("module has no symbols (stripped?)\n");
        set_load_error(info, "module has no symbols (stripped?)");
        return -ENOEXEC;
    }

    symsec = &info->sechdrs[info->index.sym];
    info->index.str = symsec->sh_link;
    if (!info->index.str || info->index.str >= info->hdr->e_shnum || symsec->sh_entsize != sizeof(Elf32_Sym) ||
        !symsec->sh_size || symsec->sh_size % sizeof(Elf32_Sym)) {
        set_load_error(info, "symbol table layout is invalid");
        return -ENOEXEC;
    }
    strsec = &info->sechdrs[info->index.str];
    if (strsec->sh_type != SHT_STRTAB || !strsec->sh_size) {
        set_load_error(info, "symbol string table is invalid");
        return -ENOEXEC;
    }
    info->strtab = (char *)strsec->sh_addr;
    symbols = (Elf32_Sym *)symsec->sh_addr;

    for (unsigned int i = 0; i < symsec->sh_size / sizeof(Elf32_Sym); i++) {
        Elf32_Sym *sym = &symbols[i];
        if (sym->st_name >= strsec->sh_size ||
            !string_is_terminated(info->strtab + sym->st_name, strsec->sh_size - sym->st_name)) {
            set_load_error(info, "symbol name offset is invalid");
            return -ENOEXEC;
        }
        if (ELF32_ST_TYPE(sym->st_info) == STT_TLS) {
            set_load_error(info, "TLS symbols are not supported in i386 KPMs");
            return -ENOEXEC;
        }
        if (sym->st_shndx == SHN_UNDEF || sym->st_shndx == SHN_ABS || sym->st_shndx == SHN_COMMON) continue;
        if (sym->st_shndx >= SHN_LORESERVE || sym->st_shndx >= info->hdr->e_shnum) {
            set_load_error(info, "symbol section index is invalid");
            return -ENOEXEC;
        }
    }
    return 0;
}

static int elf_header_check(struct load_info *info)
{
    if (!info->hdr || info->len < sizeof(*(info->hdr))) {
        set_load_error(info, "ELF header is truncated");
        return -ENOEXEC;
    }
    if (memcmp(info->hdr->e_ident, ELFMAG, SELFMAG) || info->hdr->e_ident[EI_CLASS] != ELFCLASS32 ||
        info->hdr->e_ident[EI_DATA] != ELFDATA2LSB || info->hdr->e_ident[EI_VERSION] != EV_CURRENT ||
        info->hdr->e_type != ET_REL || !elf_check_arch(info->hdr) || info->hdr->e_version != EV_CURRENT ||
        info->hdr->e_ehsize != sizeof(Elf32_Ehdr) || info->hdr->e_shentsize != sizeof(Elf32_Shdr) ||
        info->hdr->e_shnum < 2) {
        set_load_error(info, "ELF header is not a supported i386 relocatable module");
        return -ENOEXEC;
    }
    if (info->hdr->e_shoff < sizeof(Elf32_Ehdr) || info->hdr->e_shoff >= info->len ||
        info->hdr->e_shnum > (info->len - info->hdr->e_shoff) / sizeof(Elf32_Shdr)) {
        set_load_error(info, "ELF section headers are invalid");
        return -ENOEXEC;
    }
    return 0;
}

struct module modules = { 0 };
static spinlock_t module_lock;

long load_module_ex(const void *data, int len, const char *args, const char *event, const char *source,
                    void *__user reserved)
{
    struct load_info load_info = { .len = len, .hdr = data };
    struct load_info *info = &load_info;
    long rc = 0;

    if (!data || len <= 0) {
        rc = -EINVAL;
        set_load_error(info, "module buffer is null or empty");
        goto out;
    }
    if ((rc = elf_header_check(info))) goto out;
    if ((rc = setup_load_info(info))) goto out;

    if (find_module(info->info.name)) {
        logkfd("%s exist\n", info->info.name);
        set_load_error(info, "module already exists");
        rc = -EEXIST;
        goto out;
    }

    struct module *mod = (struct module *)vmalloc(sizeof(struct module));
    if (!mod) {
        set_load_error(info, "allocate module state failed");
        rc = -ENOMEM;
        goto out;
    }
    memset(mod, 0, sizeof(struct module));
    snprintf(mod->load_event, sizeof(mod->load_event), "%s", event ? event : "");
    snprintf(mod->load_source, sizeof(mod->load_source), "%s", source ? source : "embedded");

    if (args) {
        mod->args = vmalloc(strlen(args) + 1);
        if (!mod->args) {
            set_load_error(info, "allocate module args failed");
            rc = -ENOMEM;
            goto free1;
        }
        strcpy(mod->args, args);
    }

    layout_sections(mod, info);
    layout_symtab(mod, info);

    if ((rc = move_module(mod, info))) {
        set_load_error(info, "allocate executable module memory failed");
        goto free;
    }
    if ((rc = simplify_symbols(mod, info))) {
        if (!info->info.error_msg[0]) set_load_error(info, "symbol resolution failed");
        goto free;
    }
    if ((rc = apply_relocations(mod, info))) {
        set_load_error(info, rc == -ERANGE ? "relocation value overflow" : "invalid or unsupported relocation");
        goto free;
    }
    if (!mod->init || !*mod->init || !mod->exit || !*mod->exit) {
        rc = -ENOEXEC;
        set_load_error(info, "module init or exit callback is null");
        goto free;
    }

    flush_icache_all();

    rc = (*mod->init)(mod->args, event, reserved);

    if (!rc) {
        logkfi("[%s] succeed with [%s] \n", mod->info.name, args ? args : "");
        list_add_tail(&mod->list, &modules.list);
        goto out;
    } else {
        set_load_error(info, "module init failed");
        logkfi("[%s] failed with [%s] error: %d, try exit ...\n", mod->info.name, args ? args : "", rc);
        (*mod->exit)(reserved);
    }

free:
    if (mod->args) kvfree(mod->args);
    if (mod->start) kp_free_exec(mod->start);
free1:
    kvfree(mod);
out:
    set_kpm_load_result(reserved, rc, rc ? load_error(info, "load module failed") : "module loaded");
    return rc;
}

// todo: lock
long unload_module(const char *name, void *__user reserved)
{
    if (!name) return -EINVAL;
    logkfe("name: %s\n", name);

    rcu_read_lock();
    long rc = 0;

    struct module *mod = find_module(name);
    if (!mod) {
        rc = -ENOENT;
        goto out;
    }
    list_del(&mod->list);
    rc = (*mod->exit)(reserved);

    if (mod->args) kvfree(mod->args);
    if (mod->ctl_args) kvfree(mod->ctl_args);

    kp_free_exec(mod->start);
    kvfree(mod);

    logkfi("name: %s, rc: %d\n", name, rc);

out:
    rcu_read_unlock();
    return rc;
}

long load_module(const void *data, int len, const char *args, const char *event, void *__user reserved)
{
    return load_module_ex(data, len, args, event, "embedded", reserved);
}

long load_module_path_event(const char *path, const char *args, const char *event, void *__user reserved)
{
    long rc = 0;
    if (!path) {
        rc = -EINVAL;
        set_kpm_load_result(reserved, rc, "module path is null");
        return rc;
    }
    logkfd("%s\n", path);

    struct file *filp = filp_open(path, O_RDONLY, 0);
    if (unlikely(!filp || IS_ERR(filp))) {
        logkfe("open module: %s error\n", path);
        rc = filp ? PTR_ERR(filp) : -ENOENT;
        set_kpm_load_result(reserved, rc, "open module file failed");
        goto out;
    }
    loff_t len = vfs_llseek(filp, 0, SEEK_END);
    logkfd("module size: %llx\n", len);
    if (len <= 0 || len > 0x7fffffffLL || vfs_llseek(filp, 0, SEEK_SET) < 0) {
        rc = len < 0 ? (long)len : -EFBIG;
        set_kpm_load_result(reserved, rc, "module file size or seek is invalid");
        goto close;
    }

    void *data = vmalloc(len);
    if (!data) {
        rc = -ENOMEM;
        set_kpm_load_result(reserved, rc, "allocate module file buffer failed");
        goto close;
    }
    memset(data, 0, len);

    loff_t pos = 0;
    ssize_t read_len = kernel_read(filp, data, len, &pos);
    filp_close(filp, 0);
    filp = 0;

    if (read_len != len || pos != len) {
        logkfe("read module: %s error\n", path);
        rc = -EIO;
        set_kpm_load_result(reserved, rc, "read module file failed");
        goto free;
    }

    rc = load_module_ex(data, len, args, event ? event : "load-file", "file", reserved);
free:
    kvfree(data);
close:
    if (filp) filp_close(filp, 0);
out:
    return rc;
}

long load_module_path(const char *path, const char *args, void *__user reserved)
{
    return load_module_path_event(path, args, "load-file", reserved);
}

long module_control0(const char *name, const char *ctl_args, char *__user out_msg, int outlen)
{
    if (!name || !ctl_args) return -EINVAL;
    int args_len = strlen(ctl_args);
    if (args_len <= 0) return -EINVAL;

    logkfi("name %s, args: %s\n", name, ctl_args);

    long rc = 0;
    rcu_read_lock();

    struct module *mod = find_module(name);
    if (!mod) {
        rc = -ENOENT;
        goto out;
    }

    if (!mod->ctl0 || !*mod->ctl0) {
        logkfe("no ctl0\n");
        rc = -ENOSYS;
        goto out;
    }

    if (mod->ctl_args) kvfree(mod->ctl_args);

    mod->ctl_args = vmalloc(args_len + 1);
    if (!mod->ctl_args) {
        rc = -ENOMEM;
        goto out;
    }

    strcpy(mod->ctl_args, ctl_args);

    rc = (*mod->ctl0)(mod->ctl_args, out_msg, outlen);

    logkfi("name: %s, rc: %d\n", name, rc);
out:
    rcu_read_unlock();
    return rc;
}

long module_control1(const char *name, void *a1, void *a2, void *a3)
{
    logkfi("name %s, a1: %llx, a2: %llx, a3: %llx\n", name, a1, a2, a3);
    long rc = 0;
    rcu_read_lock();

    struct module *mod = find_module(name);
    if (!mod) {
        rc = -ENOENT;
        goto out;
    }

    if (!mod->ctl1 || !*mod->ctl1) {
        logkfe("no ctl1\n");
        rc = -ENOSYS;
        goto out;
    }

    rc = (*mod->ctl1)(a1, a2, a3);

    logkfi("name: %s, rc: %d\n", name, rc);
out:
    rcu_read_unlock();
    return rc;
}

long notify_modules_event(const char *event, const char *args, void *__user reserved)
{
    if (!event) return -EINVAL;

    long result = 0;
    int count = 0;
    rcu_read_lock();

    struct module *pos;
    list_for_each_entry(pos, &modules.list, list)
    {
        if (!pos->event || !*pos->event) continue;

        long rc = (*pos->event)(event, args, reserved);
        logkfi("event: %s, module: %s, rc: %ld\n", event, pos->info.name, rc);
        if (rc < 0 && !result) result = rc;
        count++;
    }

    rcu_read_unlock();
    return result ?: count;
}
KP_EXPORT_SYMBOL(notify_modules_event);

struct module *find_module(const char *name)
{
    struct module *pos;
    list_for_each_entry(pos, &modules.list, list)
    {
        if (!strcmp(name, pos->info.name)) {
            return pos;
        }
    }
    return 0;
}

int get_module_nums()
{
    rcu_read_lock();

    struct module *pos;
    int n = 0;
    list_for_each_entry(pos, &modules.list, list)
    {
        n++;
    }
    rcu_read_unlock();

    logkfd("%d\n", n);
    return n;
}

int list_modules(char *out_names, int size)
{
    if (!out_names || size <= 0) return -EINVAL;
    out_names[0] = '\0';

    rcu_read_lock();

    struct module *pos;
    int off = 0;
    int rc = 0;
    list_for_each_entry(pos, &modules.list, list)
    {
        int remaining = size - off;
        if (remaining <= 1) {
            rc = -ENOBUFS;
            break;
        }
        int written = snprintf(out_names + off, remaining, "%s\n", pos->info.name);
        if (written < 0 || written >= remaining) {
            rc = written < 0 ? written : -ENOBUFS;
            break;
        }
        off += written;
    }

    rcu_read_unlock();
    if (rc < 0) {
        out_names[0] = '\0';
        return rc;
    }
    if (off > 0) out_names[off - 1] = '\0';
    return off;
}

int get_module_info(const char *name, char *out_info, int size)
{
    if (!name || !out_info || size <= 0) return -EINVAL;
    out_info[0] = '\0';

    rcu_read_lock();

    struct module *mod = find_module(name);
    if (!mod) {
        rcu_read_unlock();
        return -ENOENT;
    }

    int sz = snprintf(out_info, size,
                      "name=%s\n"
                      "version=%s\n"
                      "license=%s\n"
                      "author=%s\n"
                      "description=%s\n"
                      "args=%s\n",
                      mod->info.name, mod->info.version, mod->info.license ? mod->info.license : "",
                      mod->info.author ? mod->info.author : "", mod->info.description ? mod->info.description : "",
                      mod->args ? mod->args : "");

    if (sz >= 0 && sz < size) {
        int tail = snprintf(out_info + sz, size - sz,
                            "load_event=%s\n"
                            "load_source=%s\n",
                            mod->load_event, mod->load_source);
        if (tail > 0) sz += tail;
    }

    out_info[size - 1] = '\0';
    logkfd("%s", out_info);

    rcu_read_unlock();
    return sz;
}

void module_init()
{
    INIT_LIST_HEAD(&modules.list);
    spin_lock_init(&module_lock);
}
