/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * x86_64 payload runtime core: the arch-independent globals and helpers
 * from base/start.c, driven by the x86 preset instead of the arm64
 * .start.data section. Runs inside the patched kernel: every symbol is
 * resolved through kallsyms at boot, all addresses are runtime-derived
 * (RIP-relative), nothing is baked at link time.
 */

#include <common.h>
#include <ktypes.h>
#include <kallsyms.h>
#include <compiler.h>
#include <symbol.h>
#include <predata.h>
#include <pgtable.h>
#include <log.h>
#include <stdarg.h>

#include "tlsf.h"

#include <preset.h>

#include "x86_runtime.h"

/* This default must precede x86_runtime_start(): an undefined preprocessor
 * macro evaluates to zero in the stage checks inside that function. */
#ifndef X86_PATCH_STAGE
#define X86_PATCH_STAGE 6
#endif
#ifndef X86_PATCH_SUB
#define X86_PATCH_SUB 3
#endif

/* KPM memory pools: executable (module text) and data. Plain initialized
 * .data so the blob carries them and the injector's hole check covers the
 * full payload; the zero-run placement makes them executable. */
#define X86_ROX_ARENA_SIZE (256 << 10)
#define X86_RW_ARENA_SIZE (128 << 10)

/* provided by kernel/x86/hook.c: registers the hook arena extents */
void x86_hook_mem_init(void);

uint64_t x86_relocation_count = 0;
uint64_t x86_relocation_base = 0;

extern setup_header_t x86_header;
extern setup_preset_t x86_setup_preset;

/* ------------------------------------------------------------------ */
/* Globals shared with the runtime (base/start.c equivalents)          */
/* ------------------------------------------------------------------ */

setup_header_t *setup_header = 0;
KP_EXPORT_SYMBOL(setup_header);

int (*kallsyms_on_each_symbol)(int (*fn)(void *data, const char *name, struct module *module, unsigned long addr),
                               void *data) = 0;
KP_EXPORT_SYMBOL(kallsyms_on_each_symbol);

unsigned long (*kallsyms_lookup_name)(const char *name) = 0;
KP_EXPORT_SYMBOL(kallsyms_lookup_name);

void (*printk)(const char *fmt, ...) = 0;
KP_EXPORT_SYMBOL(printk);

int (*vsnprintf)(char *buf, size_t size, const char *fmt, va_list args) = 0;
KP_EXPORT_SYMBOL(vsnprintf);

uint32_t kver = 0;
KP_EXPORT_SYMBOL(kver);

uint32_t kpver = 0;
KP_EXPORT_SYMBOL(kpver);

endian_t endian = little;
KP_EXPORT_SYMBOL(endian);

unsigned long link_base_addr = 0;
unsigned long runtime_base_addr = 0;
KP_EXPORT_SYMBOL(runtime_base_addr);

uint64_t kernel_va = 0;
KP_EXPORT_SYMBOL(kernel_va);
uint64_t kernel_pa = 0;
int64_t kernel_size = 0;
int64_t page_shift = 12;
int64_t page_size = 0x1000;
KP_EXPORT_SYMBOL(page_size);

uint64_t kernel_stext_va = 0;

/* x86_64 maps the kernel text at __START_KERNEL_map + physical address:
 * va - kimage_voffset is the physical address of any image mapping */
uint64_t kimage_voffset = 0xffffffff80000000ull;
KP_EXPORT_SYMBOL(kimage_voffset);
uint64_t linear_voffset = 0;
KP_EXPORT_SYMBOL(linear_voffset);

/* direct-map base (page_offset_base; randomized with CONFIG_RANDOMIZE_MEMORY) */
static uint64_t x86_page_offset = 0xffff888000000000ull;

/* current page tables: CR3 is physical; the direct-map VA lets the walker
 * dereference entries. Kernel mappings are global, so the boot task's
 * CR3 works for every kernel-space walk. */
uint64_t pgd_pa = 0;
KP_EXPORT_SYMBOL(pgd_pa);
uint64_t pgd_va = 0;
KP_EXPORT_SYMBOL(pgd_va);

static inline uint64_t x86_read_cr3(void)
{
    uint64_t v;
    __asm__ volatile("movq %%cr3, %0" : "=r"(v));
    return v;
}

static inline uint64_t x86_read_gs_base(void)
{
    uint32_t lo, hi;
    __asm__ volatile("rdmsr" : "=a"(lo), "=d"(hi) : "c"(0xc0000101U)); /* MSR_GS_BASE */
    return ((uint64_t)hi << 32) | lo;
}

static inline uint64_t x86_read_kernel_gs_base(void)
{
    uint32_t lo, hi;
    __asm__ volatile("rdmsr" : "=a"(lo), "=d"(hi) : "c"(0xc0000102U)); /* MSR_KERNEL_GS_BASE */
    return ((uint64_t)hi << 32) | lo;
}

#define X86_PTE_ADDR_MASK 0x000ffffffffff000ull /* bits 12..51 */

/* 4-level walk returning the PTE (or leaf entry) for va; pgd is a VA. */
uint64_t *pgtable_entry(uint64_t pgd, uint64_t va)
{
    uint64_t table = pgd;
    for (int level = 0; level < 4; level++) {
        int shift = 39 - 9 * level;
        uint64_t *entry = (uint64_t *)(table + (((va >> shift) & 0x1ff) << 3));
        uint64_t e = *entry;
        if (!(e & 1)) return 0; /* not present */
        if (e & 0x80) {
            /* PS leaf: 1GB at level 1, 2MB at level 2 */
            if (level == 1 || level == 2) return entry;
            return 0;
        }
        if (level == 3) return entry;
        table = (e & X86_PTE_ADDR_MASK) + x86_page_offset;
    }
    return 0;
}
KP_EXPORT_SYMBOL(pgtable_entry);

/* physical address backing va, walking the page tables */
uint64_t pgtable_phys(uint64_t pgd, uint64_t va)
{
    uint64_t table = pgd;
    for (int level = 0; level < 4; level++) {
        int shift = 39 - 9 * level;
        uint64_t *entry = (uint64_t *)(table + (((va >> shift) & 0x1ff) << 3));
        uint64_t e = *entry;
        if (!(e & 1)) return 0;
        uint64_t pa = e & X86_PTE_ADDR_MASK;
        if (e & 0x80) {
            if (level == 1) return pa + (va & 0x7fffffffull);
            if (level == 2) return pa + (va & 0x1fffffull);
            return 0;
        }
        if (level == 3) return pa + (va & 0xfffull);
        table = pa + x86_page_offset;
    }
    return 0;
}
KP_EXPORT_SYMBOL(pgtable_phys);

/* KPM executable/data memory (module.c): tlsf pools over payload arenas */
static uint8_t x86_rox_arena[X86_ROX_ARENA_SIZE] __attribute__((aligned(16))) __attribute__((section(".data.x86_hook")));
static uint8_t x86_rw_arena[X86_RW_ARENA_SIZE] __attribute__((aligned(16))) __attribute__((section(".data.x86_hook")));
tlsf_t kp_rox_mem = 0;
KP_EXPORT_SYMBOL(kp_rox_mem);
tlsf_t kp_rw_mem = 0;
KP_EXPORT_SYMBOL(kp_rw_mem);

/* region extents used by secpass (kCFI bypass) and prot-style checks */
uint64_t _kp_rox_start = 0;
uint64_t _kp_rox_end = 0;
uint64_t _kp_hook_start = 0;
uint64_t _kp_hook_end = 0;
KP_EXPORT_SYMBOL(_kp_rox_start);
KP_EXPORT_SYMBOL(_kp_rox_end);
KP_EXPORT_SYMBOL(_kp_hook_start);
KP_EXPORT_SYMBOL(_kp_hook_end);

/* Extras are appended directly after the raw kpimg by the x86 injector. */
uint64_t _kp_extra_start = 0;
uint64_t _kp_extra_end = 0;

/* per-cpu link offset of current_task (pcpu_hot.current_task on 6.9+,
 * current_task before that); get_current() reads %gs:(off) */
uint64_t x86_pcpu_current_off = 0;
KP_EXPORT_SYMBOL(x86_pcpu_current_off);
/* Offset zero is valid for pcpu_hot.current_task, so consumers need a
 * separate initialization flag rather than testing the offset itself. */
int x86_pcpu_current_resolved = 0;

/* blob extent, used for RNG seeding like arm64's _kp_region_* */
uint64_t _kp_region_start = 0;
uint64_t _kp_region_end = 0;

/* ------------------------------------------------------------------ */
/* Boot log                                                            */
/* ------------------------------------------------------------------ */

#define BOOT_LOG_SIZE 0x2000
static char boot_log[BOOT_LOG_SIZE] = { 0 };
static int boot_log_offset = 0;
static bool boot_log_full = false;

const char *get_boot_log()
{
    return boot_log;
}

void log_boot(const char *fmt, ...)
{
    va_list va;
    int avail = (int)sizeof(boot_log) - boot_log_offset;

    if (avail > 1) {
        va_start(va, fmt);
        int ret = vsnprintf(boot_log + boot_log_offset, avail, fmt, va);
        va_end(va);
        if (ret < 0) return;
        printk("KP %s", boot_log + boot_log_offset);
        boot_log_offset += ret < avail ? ret : avail - 1;
        return;
    }

    if (!boot_log_full) {
        boot_log_full = true;
        printk("KP boot log buffer full, later messages only go to the kernel log\n");
    }
    char line[192];
    va_start(va, fmt);
    vsnprintf(line, sizeof(line), fmt, va);
    va_end(va);
    printk("KP %s", line);
}

/* ------------------------------------------------------------------ */
/* kallsyms helpers (from base/start.c, arch-independent)              */
/* ------------------------------------------------------------------ */

struct kallsyms_match_symbol_context
{
    int (*fn)(void *, unsigned long);
    const char *name;
    void *data;
};

static int kallsyms_on_each_match_symbol_cb(void *data, const char *name, struct module *unused_mod, unsigned long addr)
{
    struct kallsyms_match_symbol_context *ctx = data;

    (void)unused_mod;
    if (!name || !ctx->name) return 0;
    size_t i;
    for (i = 0; ctx->name[i]; i++) {
        if (name[i] != ctx->name[i]) return 0;
    }
    return ctx->fn(ctx->data, addr);
}

static int kallsyms_on_each_match_symbol_cb_nomod(void *data, const char *name, unsigned long addr)
{
    struct kallsyms_match_symbol_context *ctx = data;

    if (!name || !ctx->name) return 0;
    size_t i;
    for (i = 0; ctx->name[i]; i++) {
        if (name[i] != ctx->name[i]) return 0;
    }
    return ctx->fn(ctx->data, addr);
}

typedef int (*kallsyms_on_each_symbol_nomod_t)(int (*fn)(void *, const char *, unsigned long), void *data);
typedef int (*kallsyms_on_each_match_symbol_t)(int (*fn)(void *, unsigned long), const char *name, void *data);
static kallsyms_on_each_match_symbol_t kernel_kallsyms_on_each_match_symbol = 0;

int kallsyms_on_each_match_symbol(int (*fn)(void *, unsigned long), const char *name, void *data)
{
    struct kallsyms_match_symbol_context ctx;
    ctx.fn = fn;
    ctx.name = name;
    ctx.data = data;

    if (!fn || !name) return 0;
    if (kernel_kallsyms_on_each_match_symbol) {
        return kernel_kallsyms_on_each_match_symbol(fn, name, data);
    }
    if (!kallsyms_on_each_symbol) return 0;
    if (kver <= VERSION(6, 1, 0)) {
        return kallsyms_on_each_symbol(kallsyms_on_each_match_symbol_cb, &ctx);
    }
    kallsyms_on_each_symbol_nomod_t kallsyms_on_each_symbol_nomod = (kallsyms_on_each_symbol_nomod_t)kallsyms_on_each_symbol;
    return kallsyms_on_each_symbol_nomod(kallsyms_on_each_match_symbol_cb_nomod, &ctx);
}
KP_EXPORT_SYMBOL(kallsyms_on_each_match_symbol);

static bool suffix_contains_cfi(const char *suffix)
{
    for (size_t i = 0; suffix[i]; i++) {
        if (suffix[i] == 'c' && suffix[i + 1] == 'f' && suffix[i + 2] == 'i' &&
            (i == 0 || suffix[i - 1] == '.' || suffix[i - 1] == '$') &&
            (!suffix[i + 3] || suffix[i + 3] == '.' || suffix[i + 3] == '$'))
            return true;
    }
    return false;
}

static bool symbol_has_compiler_suffix(const char *name, const char *base)
{
    size_t i;
    for (i = 0; base[i]; i++) {
        if (name[i] != base[i]) return false;
    }
    if (!(name[i] == '.' || name[i] == '$') || !name[i + 1]) return false;
    if (suffix_contains_cfi(name + i + 1)) return false;
    return true;
}

struct suffix_lookup
{
    const char *base;
    unsigned long addr;
};

static int lookup_suffix_cb(void *data, const char *name, struct module *module, unsigned long addr)
{
    struct suffix_lookup *lookup = data;

    (void)module;
    if (!lookup || lookup->addr || !addr) return 0;
    if (!name) return 0;
    if (!symbol_has_compiler_suffix(name, lookup->base)) return 0;
    lookup->addr = addr;
    return 1;
}

static int lookup_suffix_cb_nomod(void *data, const char *name, unsigned long addr)
{
    struct suffix_lookup *lookup = data;

    if (!lookup || lookup->addr || !addr || !name) return 0;
    if (!symbol_has_compiler_suffix(name, lookup->base)) return 0;
    lookup->addr = addr;
    return 1;
}

unsigned long kallsyms_lookup_name_by_suffix(const char *name)
{
    if (!name) return 0;
    unsigned long addr = kallsyms_lookup_name(name);
    if (addr) return addr;
    if (!kallsyms_on_each_symbol) return 0;

    struct suffix_lookup lookup;
    lookup.base = name;
    lookup.addr = 0;

    if (kver <= VERSION(6, 1, 0)) {
        kallsyms_on_each_symbol(lookup_suffix_cb, &lookup);
    } else {
        kallsyms_on_each_symbol_nomod_t on_each_symbol = (kallsyms_on_each_symbol_nomod_t)kallsyms_on_each_symbol;
        on_each_symbol(lookup_suffix_cb_nomod, &lookup);
    }
    return lookup.addr;
}
KP_EXPORT_SYMBOL(kallsyms_lookup_name_by_suffix);

/* ------------------------------------------------------------------ */
/* x86_64 bootstrap: preset-derived symbol resolution                  */
/* ------------------------------------------------------------------ */

/* The payload blob's .setup.header sits at a fixed offset from the blob
 * start (kpimg-x86.lds: .text/.data precede .setup.header).  Derive it from
 * the linker symbols so it tracks the actual build. */
extern char _kp_blob_start[];

#define KP_X86_HEADER_OFF ((uintptr_t)&x86_header - (uintptr_t)_kp_blob_start)

/* Kernel virtual address of a flat-image offset: the blob (whose first
 * bytes are the .setup header) sits at flat offset setup_offset, so for
 * everything sharing the payload's PT_LOAD segment:
 *   va(flat) = header_va - setup_offset + flat */
static uint64_t x86_flat_to_va(setup_header_t *header, setup_preset_t *preset, uint64_t flat_offset)
{
    /* Convert flat kernel image offset to kernel virtual address.
     * The flat offsets are from the start of the decompressed kernel image.
     * The payload blob was injected at flat offset preset->setup_offset and
     * the header lives at the blob TAIL (offset 0x39f20 within the blob), so
     * header_va = image_base_va + setup_offset + 0x39f20 and therefore:
     *   image_base_va = header_va - setup_offset - 0x39f20
     *   va(flat_off)  = image_base_va + flat_off
     * The old code omitted the 0x39f20 header offset, shifting every
     * resolved symbol by +0x39f20 (the first indirect call then landed in
     * the middle of an unrelated function and faulted before any printk).
     */
    return (uint64_t)header - (uint64_t)preset->setup_offset - KP_X86_HEADER_OFF + flat_offset;
}

void x86_current_refresh(void)
{
    x86_pcpu_current_resolved = 0;
    uint64_t percpu_start = kallsyms_lookup_name("__per_cpu_start");
    uint64_t current_symbol = kallsyms_lookup_name("pcpu_hot");
    if (!current_symbol) current_symbol = kallsyms_lookup_name("current_task");
    if (!current_symbol && kver >= VERSION(6, 9, 0)) current_symbol = percpu_start;

    uint64_t *percpu_offsets = (uint64_t *)kallsyms_lookup_name("__per_cpu_offset");
    if (!current_symbol || !percpu_offsets) {
        log_boot("KP x86: cannot resolve current task (sym %llx, percpu offsets %llx)\n", current_symbol,
                 (uint64_t)percpu_offsets);
        return;
    }

    uint64_t gs_base = x86_read_gs_base();
    uint64_t kernel_gs_base = x86_read_kernel_gs_base();
    uint64_t active_gs = gs_base ? gs_base : kernel_gs_base;
    uint64_t live_slot = current_symbol + percpu_offsets[0];
    x86_pcpu_current_off = live_slot - active_gs;
    x86_pcpu_current_resolved = active_gs != 0;
    log_boot("KP x86: current sym %llx, percpu start %llx, cpu0 delta %llx, gs %llx/%llx, live slot %llx, offset %llx\n",
             current_symbol, percpu_start, percpu_offsets[0], gs_base, kernel_gs_base, live_slot,
             x86_pcpu_current_off);
}

int x86_runtime_start(setup_header_t *header, setup_preset_t *preset)
{
    kernel_va = 0;
    kernel_pa = 0;
    kernel_size = preset->kernel_size;
    page_shift = preset->page_shift > 0 ? preset->page_shift : 12;
    page_size = 1 << page_shift;

    /* x86_apply_relocations() has already rebased every static pointer.
     * Keep link2runtime() as the identity map so symbol_init() and the syscall
     * table setup do not relocate those pointers a second time. */
    runtime_base_addr = (uint64_t)header - KP_X86_HEADER_OFF;
    link_base_addr = runtime_base_addr;
    _kp_region_start = runtime_base_addr;
    _kp_region_end = _kp_region_start + (uint64_t)preset->kpimg_size + (uint64_t)preset->extra_size;
    _kp_extra_start = _kp_region_start + (uint64_t)preset->kpimg_size;
    _kp_extra_end = _kp_extra_start + (uint64_t)preset->extra_size;

    /* resolve the bootstrap trinity from the preset's flat offsets.
     * NOTE: the preset fields are FLAT IMAGE OFFSETS (from the start of the
     * decompressed kernel), NOT offsets from the payload blob. The old code
     * passed them straight to x86_flat_to_va(), which subtracts setup_offset
     * a second time, yielding header_va + kallsyms_lookup_name_offset instead
     * of the real symbol (e.g. 0xffffffff81000000+0x39f20+0x3be2f0). The
     * resulting bogus kallsyms_lookup_name made the first indirect call fault
     * silently inside start_kernel, so no KP line ever appeared. */
    if (preset->kallsyms_lookup_name_offset <= 0 || preset->printk_offset <= 0) return -1;

    kallsyms_lookup_name = (typeof(kallsyms_lookup_name))x86_flat_to_va(header, preset,
                                                                       (uint64_t)preset->kallsyms_lookup_name_offset);
    if (!kallsyms_lookup_name) return -1;

    printk = (typeof(printk))kallsyms_lookup_name("_printk");
    if (!printk) printk = (typeof(printk))kallsyms_lookup_name("printk");
    if (!printk) return -1;

    vsnprintf = (typeof(vsnprintf))kallsyms_lookup_name("vsnprintf");
    if (!vsnprintf) {
        printk("KP x86: failed to resolve vsnprintf\n");
        return -1;
    }

    log_boot("KP x86: applied %llu relocations at base %llx\n", x86_relocation_count, x86_relocation_base);

    setup_header = header;
    kver = VERSION(preset->kernel_version.major, preset->kernel_version.minor, preset->kernel_version.patch);
    kpver = VERSION(header->kp_version.major, header->kp_version.minor, header->kp_version.patch);
    endian = little;

    /* base of the flat kernel image in the virtual mapping */
    kernel_va = x86_flat_to_va(header, preset, 0);

#if X86_PATCH_STAGE >= 2
    log_boot("KP x86 stage%d: trinity up, kallsyms %llx printk %llx vsnprintf %llx\n", X86_PATCH_STAGE,
             (uint64_t)kallsyms_lookup_name, (uint64_t)printk, (uint64_t)vsnprintf);

    kernel_stext_va = kallsyms_lookup_name("_stext");

    kallsyms_on_each_symbol = (typeof(kallsyms_on_each_symbol))kallsyms_lookup_name("kallsyms_on_each_symbol");
    kernel_kallsyms_on_each_match_symbol =
        (kallsyms_on_each_match_symbol_t)kallsyms_lookup_name("kallsyms_on_each_match_symbol");

    /* current_task is resolved later by x86_current_refresh(), called from
     * rest_init after setup_percpu() has populated __per_cpu_offset and the
     * kernel GS base. Computing it at start_kernel yields zeros/stale slots. */

    uint64_t page_offset_base_addr = (uint64_t)kallsyms_lookup_name("page_offset_base");
    log_boot("KP x86: page_offset_base symbol %llx\n", page_offset_base_addr);
#if X86_PATCH_SUB >= 2
    /* direct-map base: randomized on CONFIG_RANDOMIZE_MEMORY kernels */
    uint64_t *page_offset_base = (uint64_t *)page_offset_base_addr;
    if (page_offset_base && *page_offset_base) {
        x86_page_offset = *page_offset_base;
    }
    linear_voffset = x86_page_offset; /* va - linear_voffset = pa in the direct map */

    /* current page tables for the shared walkers: mask CR3's PCID and
     * no-flush bits (bit 63, bits 0-2) to get the physical PGD */
    pgd_pa = x86_read_cr3() & 0x000ffffffffff000ull;
    pgd_va = pgd_pa + x86_page_offset;
#endif

    log_boot("KP x86 stage%d: syms up, pcpu gs-offset %llx page_off %llx cr3 %llx\n", X86_PATCH_STAGE,
             x86_pcpu_current_off, x86_page_offset, pgd_pa);
#endif

#if X86_PATCH_STAGE >= 3
    /* physical base of the kernel image: the text mapping is
     * __START_KERNEL_map + phys, so pa = va - kimage_voffset */
    kernel_pa = kernel_va - kimage_voffset;

    /* sub-bisect inside stage 3 (X86_PATCH_SUB, separate from the main gate
     * so the >= 4/5/6 stage gates stay off): 1 = kernel_pa only,
     * 2 = + hook_mem_init, 3 (default) = + the stage log */
#if X86_PATCH_SUB >= 2
    /* hook engine memory extents (chains live in its arena) */
    x86_hook_mem_init();
#endif

#if X86_PATCH_SUB >= 3
    log_boot("KP x86 stage%d: pa %llx hook extents %llx-%llx\n", X86_PATCH_STAGE, kernel_pa, _kp_hook_start,
             _kp_hook_end);
#endif
#endif

#if X86_PATCH_STAGE >= 4
    /* KPM memory pools */
    kp_rox_mem = tlsf_create_with_pool(x86_rox_arena, sizeof(x86_rox_arena));
    kp_rw_mem = tlsf_create_with_pool(x86_rw_arena, sizeof(x86_rw_arena));
    _kp_rox_start = (uint64_t)x86_rox_arena;
    _kp_rox_end = _kp_rox_start + sizeof(x86_rox_arena);

    log_boot("KP x86: runtime up (kernel %x, kp %x), kallsyms at %llx, current off %llx\n", kver, kpver,
             (uint64_t)kallsyms_lookup_name, x86_pcpu_current_off);
    log_boot("KP x86: kernel va %llx pa %llx, page offset %llx, rox %llx-%llx\n", kernel_va, kernel_pa,
             x86_page_offset, _kp_rox_start, _kp_rox_end);
#endif

    return 0;
}

/* provided by base/symbol.c and patch/patch.c (shared runtime sources) */
void symbol_init();
int patch();

/* Boot bisect gate: stages bring the runtime up one block at a time so a
 * boot failure isolates the crashing stage. 0 reproduces the proven
 * bootstrap-only payload; 1 resolves kallsyms/printk/vsnprintf only;
 * 2 adds the symbol lookups (pcpu/page_offset/cr3); 3 adds kernel_pa +
 * hook extents; 4 adds the tlsf memory pools; 5 adds predata_init/
 * symbol_init; 6 (default) runs the full patch() chain. */
int x86_patch_init(setup_header_t *header, setup_preset_t *preset)
{
#if X86_PATCH_STAGE < 1
    /* stage 0: placement + compressor verification only */
    (void)header;
    (void)preset;
    return 0;
#else
    int rc = x86_runtime_start(header, preset);
    if (rc) return rc;

#if X86_PATCH_STAGE >= 5
    predata_init();
    log_boot("KP x86: predata_init done\n");

    symbol_init();
    log_boot("KP x86: symbol_init done\n");
#endif

#if X86_PATCH_STAGE >= 6
    rc = patch();
    log_boot("KP x86: patch done: %d\n", rc);
#endif
    return rc;
#endif
}
