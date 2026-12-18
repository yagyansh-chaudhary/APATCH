/* SPDX-License-Identifier: GPL-2.0-or-later */
/* i386 runtime bootstrap. The assembly entry has already applied all RELATIVE
 * relocations, so ordinary PIC C and the exported symbol table are safe here. */

#include <ktypes.h>
#include <kallsyms.h>
#include <compiler.h>
#include <symbol.h>
#include <predata.h>
#include <log.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdbool.h>

#include "tlsf.h"
#include "x86_32_runtime.h"

#ifndef VERSION
#define VERSION(major, minor, patch) (((major) << 16) + ((minor) << 8) + (patch))
#endif

typedef enum {
    little = 0,
    big = 1
} endian_t;

extern char _kp_blob_start[];
extern setup_header_t x86_32_header;
extern setup_preset_t x86_32_setup_preset;

/* These variables are defined by x86_32/hook.c. They hold i386 VAs and are
 * deliberately 32-bit here; changing only one side to uint64_t would overwrite
 * adjacent globals. common.h still needs the matching arch-width cleanup. */
extern uint32_t _kp_hook_start;
extern uint32_t _kp_hook_end;
extern uint32_t _kp_extra_start;
extern uint32_t _kp_extra_end;
extern uint32_t _kp_rox_start;
extern uint32_t _kp_rox_end;
extern uint32_t _kp_rw_start;
extern uint32_t _kp_rw_end;
extern uint32_t _kp_region_start;
extern uint32_t _kp_region_end;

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

/* Static PIE relocations have already converted link addresses to runtime
 * addresses. symbol_init() and link2runtime() must therefore be identity maps. */
unsigned long link_base_addr = 0;
unsigned long runtime_base_addr = 0;
KP_EXPORT_SYMBOL(runtime_base_addr);

uint32_t kernel_va = 0;
KP_EXPORT_SYMBOL(kernel_va);
uint32_t kernel_pa = 0;
int32_t kernel_size = 0;
int32_t page_shift = 12;
int32_t page_size = 0x1000;
KP_EXPORT_SYMBOL(page_size);
uint32_t kernel_stext_va = 0;

uint32_t kimage_voffset = 0xc0000000;
KP_EXPORT_SYMBOL(kimage_voffset);
uint32_t linear_voffset = 0;
KP_EXPORT_SYMBOL(linear_voffset);
uint32_t pgd_pa = 0;
KP_EXPORT_SYMBOL(pgd_pa);
uint32_t pgd_va = 0;
KP_EXPORT_SYMBOL(pgd_va);

static inline uint32_t x86_32_read_cr3(void)
{
    uint32_t value;
    __asm__ volatile("movl %%cr3, %0" : "=r"(value));
    return value;
}

uint32_t x86_pcpu_current_off = 0;
KP_EXPORT_SYMBOL(x86_pcpu_current_off);
bool x86_pcpu_current_resolved = false;
KP_EXPORT_SYMBOL(x86_pcpu_current_resolved);
uint32_t stack_in_task_offset = 0;
KP_EXPORT_SYMBOL(stack_in_task_offset);
uint32_t thread_size = 0;
KP_EXPORT_SYMBOL(thread_size);

#define X86_32_ROX_ARENA_SIZE (256 << 10)
#define X86_32_RW_ARENA_SIZE (128 << 10)
#define X86_32_HOOK_ARENA_SIZE (256 << 10)

extern int x86_32_hook_mem_init(void);
extern uint8_t x86_32_hook_arena[];
uint8_t x86_rox_arena[X86_32_ROX_ARENA_SIZE] __attribute__((aligned(16), section(".data.x86_hook")));
uint8_t x86_rw_arena[X86_32_RW_ARENA_SIZE] __attribute__((aligned(16), section(".data.x86_hook")));
KP_EXPORT_SYMBOL(x86_rox_arena);
KP_EXPORT_SYMBOL(x86_rw_arena);

tlsf_t kp_rox_mem = 0;
KP_EXPORT_SYMBOL(kp_rox_mem);
tlsf_t kp_rw_mem = 0;
KP_EXPORT_SYMBOL(kp_rw_mem);

char kernel_version_str[64] = { 0 };
KP_EXPORT_SYMBOL(kernel_version_str);

#define BOOT_LOG_SIZE 0x2000
static char boot_log[BOOT_LOG_SIZE];
static int boot_log_offset;
static bool boot_log_full;

const char *get_boot_log(void)
{
    return boot_log;
}
KP_EXPORT_SYMBOL(get_boot_log);

void log_boot(const char *fmt, ...)
{
    if (!printk || !vsnprintf) return;

    int avail = (int)sizeof(boot_log) - boot_log_offset;
    if (avail > 1) {
        va_list args;
        va_start(args, fmt);
        int ret = vsnprintf(boot_log + boot_log_offset, avail, fmt, args);
        va_end(args);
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
    va_list args;
    va_start(args, fmt);
    vsnprintf(line, sizeof(line), fmt, args);
    va_end(args);
    printk("KP %s", line);
}
KP_EXPORT_SYMBOL(log_boot);

static void x86_32_format_kernel_version(const version_t *version)
{
    unsigned int parts[3] = { version->major, version->minor, version->patch };
    int pos = 0;
    for (int part = 0; part < 3; part++) {
        unsigned int value = parts[part];
        char digits[3];
        int count = 0;
        do {
            digits[count++] = (char)('0' + value % 10);
            value /= 10;
        } while (value && count < (int)sizeof(digits));
        while (count && pos < (int)sizeof(kernel_version_str) - 1) kernel_version_str[pos++] = digits[--count];
        if (part != 2 && pos < (int)sizeof(kernel_version_str) - 1) kernel_version_str[pos++] = '.';
    }
    kernel_version_str[pos] = 0;
}

int x86_32_runtime_start(setup_header_t *header, setup_preset_t *preset)
{
    if (preset->kpimg_size <= 0 || preset->extra_size < 0 || preset->setup_offset < 0 ||
        preset->kernel_size <= 0 || preset->kernel_size > 0x7fffffffLL ||
        preset->kallsyms_lookup_name_offset < 0)
        return -1;

    runtime_base_addr = (unsigned long)(uintptr_t)_kp_blob_start;
    link_base_addr = runtime_base_addr;

    uint64_t setup_offset = (uint64_t)preset->setup_offset;
    if (setup_offset > runtime_base_addr) return -1;
    uint64_t image_base = (uint64_t)runtime_base_addr - setup_offset;
    if (image_base > 0xffffffffULL) return -1;
    kernel_va = (uint32_t)image_base;

    uint64_t kallsyms_va = image_base + (uint64_t)preset->kallsyms_lookup_name_offset;
    if (kallsyms_va > 0xffffffffULL) return -1;

    uint64_t blob_size = (uint64_t)preset->kpimg_size;
    uint64_t extra_size = (uint64_t)preset->extra_size;
    if (blob_size > 0xffffffffULL || extra_size > 0xffffffffULL || blob_size + extra_size > 0xffffffffULL)
        return -1;
    uint64_t region_end = (uint64_t)runtime_base_addr + blob_size + extra_size;
    uint64_t extra_start = (uint64_t)runtime_base_addr + blob_size;
    if (region_end >= 0x100000000ULL || extra_start > 0xffffffffULL) return -1;

    _kp_region_start = (uint32_t)runtime_base_addr;
    _kp_region_end = (uint32_t)region_end;
    _kp_extra_start = (uint32_t)extra_start;
    _kp_extra_end = (uint32_t)region_end;

    setup_header = header;
    kernel_size = (int32_t)preset->kernel_size;
    kernel_stext_va = kernel_va;
    kernel_pa = kernel_va - kimage_voffset;
    page_shift = preset->page_shift > 0 && preset->page_shift < 31 ? (int32_t)preset->page_shift : 12;
    page_size = (int32_t)(1U << page_shift);
    pgd_pa = x86_32_read_cr3() & 0xffffffe0U; /* PAE PDPT, 32-byte aligned */
    pgd_va = pgd_pa + kimage_voffset;

    kver = VERSION(preset->kernel_version.major, preset->kernel_version.minor, preset->kernel_version.patch);
    kpver = VERSION(header->kp_version.major, header->kp_version.minor, header->kp_version.patch);
    endian = little;
    x86_32_format_kernel_version(&preset->kernel_version);

    /* Preset symbol values are flat kernel-image offsets, not offsets from the
       preset/blob. The injected blob begins at flat setup_offset. */
    kallsyms_lookup_name = (typeof(kallsyms_lookup_name))(uintptr_t)(uint32_t)kallsyms_va;
    printk = (typeof(printk))kallsyms_lookup_name("_printk");
    if (!printk) printk = (typeof(printk))kallsyms_lookup_name("printk");
    if (!printk) return -1;

    vsnprintf = (typeof(vsnprintf))kallsyms_lookup_name("vsnprintf");
    if (!vsnprintf) vsnprintf = (typeof(vsnprintf))kallsyms_lookup_name("_vsnprintf");
    if (!vsnprintf) return -1;

    kallsyms_on_each_symbol = (typeof(kallsyms_on_each_symbol))kallsyms_lookup_name("kallsyms_on_each_symbol");

    x86_32_hook_mem_init();
    _kp_hook_start = (uint32_t)(uintptr_t)x86_32_hook_arena;
    _kp_hook_end = _kp_hook_start + X86_32_HOOK_ARENA_SIZE;
    _kp_rox_start = (uint32_t)(uintptr_t)x86_rox_arena;
    _kp_rox_end = _kp_rox_start + sizeof(x86_rox_arena);
    _kp_rw_start = (uint32_t)(uintptr_t)x86_rw_arena;
    _kp_rw_end = _kp_rw_start + sizeof(x86_rw_arena);

    kp_rox_mem = tlsf_create_with_pool(x86_rox_arena, sizeof(x86_rox_arena));
    kp_rw_mem = tlsf_create_with_pool(x86_rw_arena, sizeof(x86_rw_arena));
    if (!kp_rox_mem || !kp_rw_mem) return -1;

    log_boot("KP x86_32: runtime up (kernel %x, kp %x), blob %lx, kernel %x, kallsyms %lx\n", kver, kpver,
             runtime_base_addr, kernel_va, (unsigned long)kallsyms_lookup_name);
    return 0;
}
