/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * x86_64 patch chain: mirrors kernel/patch/patch.c but with x86_64
 * syscall numbers and hook points.
 */

#include <log.h>
#include <ksyms.h>
#include <kallsyms.h>
#include <hook.h>
#include <accctl.h>
#include <linux/sched.h>
#include <linux/sched/task.h>
#include <linux/cred.h>
#include <linux/capability.h>
#include <syscall.h>
#include <module.h>
#include <predata.h>
#include <symbol.h>
#include <linux/string.h>
#include <uapi/asm-generic/errno.h>
#include <common.h>
#include "x86_runtime.h"

/* x86_64 syscall numbers (from asm/unistd.h) */
#define __NR_execve 59
#define __NR_execveat 322
#define __NR_openat 257
#define __NR_faccessat 269
#define __NR_getuid 102
#define __NR_geteuid 107
#define __NR_getgid 104
#define __NR_getegid 108
#define __NR_setfsuid 122
#define __NR_setfsgid 123
#define __NR_setresuid 117
#define __NR_setresgid 119
#define __NR_fstatat 262
#define __NR_newfstatat 262

/* compat (32-bit) syscall numbers on x86_64 */
#define __NR3264_execve 11
#define __NR3264_execveat 387
#define __NR3264_fstatat64 327
#define __NR3264_faccessat 334

void print_bootlog()
{
    const char *log = get_boot_log();
    char buf[1024];
    int off = 0;
    char c;
    for (int i = 0; (c = log[i]); i++) {
        if (c == '\n') {
            buf[off++] = c;
            buf[off] = '\0';
            printk("KP %s", buf);
            off = 0;
        } else {
            buf[off++] = log[i];
        }
    }
}

void before_panic(hook_fargs12_t *args, void *udata)
{
    printk("==== Start KernelPatch for Kernel panic ====\n");
    print_bootlog();
    printk("==== End KernelPatch for Kernel panic ====\n");
}

void linux_misc_symbol_init();
void linux_libs_symbol_init();
void hotpatch_symbol_init();

int resolve_struct();
int task_observer();
int hotpatch_init();
int bypass_kcfi();
int bypass_selinux();
int resolve_pt_regs();
int supercall_install();
void module_init();
int selinux_sepolicy_boot_init();
void syscall_init();
void syscall_dispatch_init();
int kstorage_init();
int su_compat_init();

#ifdef ANDROID
int android_user_init();
int android_sepolicy_flags_fix();
#endif

static void before_rest_init(hook_fargs4_t *args, void *udata)
{
    int rc = 0;
    extern uint64_t x86_pcpu_current_off;
    extern int x86_pcpu_current_resolved;
    log_boot("entering init ...\n");
    x86_current_refresh();
    log_boot("x86 current: resolved %d, gs offset %llx\n", x86_pcpu_current_resolved, x86_pcpu_current_off);

    if ((rc = hotpatch_init())) goto out;
    log_boot("hotpatch_init done: %d\n", rc);

    if ((rc = bypass_kcfi())) goto out;
    log_boot("bypass_kcfi done: %d\n", rc);

    /* Must precede supercall_install/su_compat_init so their hook_syscalln
     * calls register with the dispatcher instead of patching the table. */
    syscall_dispatch_init();

    if ((rc = resolve_struct())) goto out;
    log_boot("resolve_struct done: %d\n", rc);

    if ((rc = bypass_selinux())) goto out;
    log_boot("bypass_selinux done: %d\n", rc);

    if ((rc = task_observer())) goto out;
    log_boot("task_observer done: %d\n", rc);

    rc = supercall_install();
    log_boot("supercall_install done: %d\n", rc);

    rc = kstorage_init();
    log_boot("kstorage_init done: %d\n", rc);

    rc = su_compat_init();
    log_boot("su_compat_init done: %d\n", rc);

    log_boot("selinux_sepolicy_boot_init: %d\n", selinux_sepolicy_boot_init());

    rc = resolve_pt_regs();
    log_boot("resolve_pt_regs done: %d\n", rc);

#ifdef ANDROID
    rc = android_sepolicy_flags_fix();
    log_boot("android_sepolicy_flags_fix done: %d\n", rc);

    rc = android_user_init();
    log_boot("android_user_init done: %d\n", rc);
#endif

out:
    return;
}

static int extra_event_load_kpm(const patch_extra_item_t *extra, const char *args, const void *data, void *udata)
{
    const char *event = (const char *)udata;

    if (!event) return 0;

    if (extra->type == EXTRA_TYPE_KPM) {
        if (!strcmp(event, extra->event) || (!extra->event[0] && !strcmp(event, EXTRA_EVENT_KPM_DEFAULT))) {
            int rc = load_module(data, extra->con_size, args, event, 0);
            log_boot("load kpm: %s, event: %s, rc: %d\n", extra->name, event, rc);
        }
    }
    return 0;
}

void extra_event_init_args(const char *event, const char *args)
{
    if (!event) return;
    log_boot("event: %s\n", event);
    notify_modules_event(event, args, 0);
    on_each_extra_item(extra_event_load_kpm, (void *)event);
}
KP_EXPORT_SYMBOL(extra_event_init_args);

void extra_event_init(const char *event)
{
    extra_event_init_args(event, 0);
}
KP_EXPORT_SYMBOL(extra_event_init);

static void before_kernel_init(hook_fargs4_t *args, void *udata)
{
    extra_event_init(EXTRA_EVENT_PRE_KERNEL_INIT);
}

static void x86_finalize_memory_permissions(void);

static void after_kernel_init(hook_fargs4_t *args, void *udata)
{
    extra_event_init(EXTRA_EVENT_POST_KERNEL_INIT);
    x86_finalize_memory_permissions();
}

/* The injector uses alignment gaps that Linux later protects and frees.
 * Keep the complete 2 MiB mapping containing kpimg/extras. Smaller subranges
 * can be unmapped as a unit by the x86 protection/free paths. */
typedef int (*x86_memory_op_t)(unsigned long, int);

static void (*free_init_pages_origin)(const char *, unsigned long, unsigned long);
static int (*x86_set_memory_rwx)(unsigned long, int);
static int (*x86_set_memory_rw)(unsigned long, int);
static int (*x86_set_memory_x)(unsigned long, int);
static x86_memory_op_t x86_set_memory_ro_origin;
static x86_memory_op_t x86_set_memory_nx_origin;
static x86_memory_op_t x86_set_memory_np_origin;
static x86_memory_op_t x86_set_memory_rox_origin;
static x86_memory_op_t x86_set_memory_np_noalias_origin;

typedef int (*x86_change_page_attr_op_t)(unsigned long *, int, uint64_t, uint64_t, int, int, void *);
static x86_change_page_attr_op_t x86_change_page_attr_origin;

static int x86_memory_op_skip_payload(x86_memory_op_t op, unsigned long addr, int numpages)
{
    uint64_t begin = addr;
    uint64_t end = begin + ((uint64_t)numpages << 12);
    uint64_t kp_begin = _kp_region_start & ~0x1fffffull;
    uint64_t kp_end = (_kp_region_end + 0x1fffff) & ~0x1fffffull;
    if (!op || numpages < 0 || end < begin) return -EINVAL;
    if (end <= kp_begin || begin >= kp_end) return op(addr, numpages);

    log_boot("memory setter skip: op range %llx-%llx, preserve %llx-%llx\n", begin, end, kp_begin, kp_end);
    int rc = 0;
    if (begin < kp_begin) {
        int before = (int)((kp_begin - begin) >> 12);
        if (before > 0) rc = op(begin, before);
    }
    if (!rc && end > kp_end) {
        int after = (int)((end - kp_end) >> 12);
        if (after > 0) rc = op(kp_end, after);
    }
    return rc;
}

static int x86_set_memory_ro_guard(unsigned long addr, int numpages)
{
    return x86_memory_op_skip_payload(x86_set_memory_ro_origin, addr, numpages);
}

static int x86_set_memory_nx_guard(unsigned long addr, int numpages)
{
    return x86_memory_op_skip_payload(x86_set_memory_nx_origin, addr, numpages);
}

static int x86_set_memory_np_guard(unsigned long addr, int numpages)
{
    return x86_memory_op_skip_payload(x86_set_memory_np_origin, addr, numpages);
}

static int x86_set_memory_rox_guard(unsigned long addr, int numpages)
{
    return x86_memory_op_skip_payload(x86_set_memory_rox_origin, addr, numpages);
}

static int x86_permissions_finalized;

/* Tighten the preserved mapping once the early free/protection sequence is
 * done. Code stays executable but becomes read-only; data becomes NX. Only
 * the hook and KPM executable pools need RWX for generated code. */
static void x86_finalize_memory_permissions(void)
{
    if (x86_permissions_finalized) return;
    x86_permissions_finalized = 1;
    if (!x86_set_memory_ro_origin || !x86_set_memory_nx_origin || !x86_set_memory_x) return;

    extern char _kp_rela_start[];
    uint64_t map_begin = _kp_region_start & ~0x1fffffull;
    uint64_t map_end = (_kp_region_end + 0x1fffff) & ~0x1fffffull;
    uint64_t code_begin = _kp_region_start & ~0xfffull;
    uint64_t code_end = ((uint64_t)_kp_rela_start + 0xfff) & ~0xfffull;

    if (map_begin < _kp_region_start)
        x86_set_memory_nx_origin(map_begin, (int)((_kp_region_start - map_begin) >> 12));
    if (code_end > code_begin)
        x86_set_memory_ro_origin(code_begin, (int)((code_end - code_begin) >> 12));
    if (map_end > code_end)
        x86_set_memory_nx_origin(code_end, (int)((map_end - code_end) >> 12));

    uint64_t hook_begin = _kp_hook_start & ~0xfffull;
    uint64_t hook_end = (_kp_hook_end + 0xfff) & ~0xfffull;
    if (hook_end > hook_begin) x86_set_memory_x(hook_begin, (int)((hook_end - hook_begin) >> 12));
    uint64_t rox_begin = _kp_rox_start & ~0xfffull;
    uint64_t rox_end = (_kp_rox_end + 0xfff) & ~0xfffull;
    if (rox_end > rox_begin) x86_set_memory_x(rox_begin, (int)((rox_end - rox_begin) >> 12));
    log_boot("payload permissions finalized: code RO, data NX, hook/KPM pools X\n");
}

static void after_free_kernel_image_pages(hook_fargs4_t *args, void *udata)
{
    (void)args;
    (void)udata;
    x86_finalize_memory_permissions();
}

static int x86_set_memory_np_noalias_guard(unsigned long addr, int numpages)
{
    return x86_memory_op_skip_payload(x86_set_memory_np_noalias_origin, addr, numpages);
}

static void x86_free_init_pages(const char *what, unsigned long begin, unsigned long end)
{
    if (!free_init_pages_origin) return;

    /* free_reserved_area() may tear down a whole 2 MiB kernel mapping when
     * freeing a subrange. Exclude the entire large page containing kpimg;
     * freeing only its tail would also make the live payload non-present. */
    uint64_t kp_begin = _kp_region_start & ~0x1fffffull;
    uint64_t kp_end = (_kp_region_end + 0x1fffff) & ~0x1fffffull;
    if (end <= kp_begin || begin >= kp_end) {
        free_init_pages_origin(what, begin, end);
        return;
    }

    if (begin < kp_begin) free_init_pages_origin(what, begin, kp_begin);
    if (end > kp_end) free_init_pages_origin(what, kp_end, end);

    int pages = (int)((kp_end - kp_begin) >> 12);
    /* set_memory_ro/nx were already filtered above, so the original RWX
     * mapping is intact. Reapplying permissions here can split/unmap the
     * payload's early boot mapping on some kernels. */
    log_boot("preserved %d payload pages in init free range %llx-%llx\n", pages, (uint64_t)begin, (uint64_t)end);
}

/* Some kernels (including Bliss Zenith) call change_page_attr_set_clr
 * directly from mark_rodata_ro instead of going through set_memory_nx().
 * Split that lower-level operation around the payload's large-page mapping;
 * otherwise the very next hook transit faults on an NX page. */
static int x86_change_page_attr_guard(unsigned long *addr, int numpages, uint64_t mask_set,
                                      uint64_t mask_clr, int force, int noalias, void *data)
{
    if (!x86_change_page_attr_origin || !addr || numpages < 0) return -EINVAL;
    if (!numpages) return x86_change_page_attr_origin(addr, numpages, mask_set, mask_clr, force, noalias, data);

    uint64_t begin = *addr;
    if ((uint64_t)numpages > ((~0ull) - begin) >> 12) return -EINVAL;
    uint64_t end = begin + ((uint64_t)numpages << 12);
    uint64_t kp_begin = _kp_region_start & ~0x1fffffull;
    uint64_t kp_end = (_kp_region_end + 0x1fffff) & ~0x1fffffull;
    if (end <= kp_begin || begin >= kp_end)
        return x86_change_page_attr_origin(addr, numpages, mask_set, mask_clr, force, noalias, data);

    log_boot("CPA skip: op range %llx-%llx, preserve %llx-%llx\n", begin, end, kp_begin, kp_end);
    int rc = 0;
    if (begin < kp_begin) {
        int before = (int)((kp_begin - begin) >> 12);
        if (before > 0) rc = x86_change_page_attr_origin(addr, before, mask_set, mask_clr, force, noalias, data);
    }
    if (!rc && end > kp_end) {
        unsigned long after_addr = kp_end;
        int after = (int)((end - kp_end) >> 12);
        if (after > 0)
            rc = x86_change_page_attr_origin(&after_addr, after, mask_set, mask_clr, force, noalias, data);
    }
    return rc;
}

int patch()
{
    linux_libs_symbol_init();
    linux_misc_symbol_init();
    hotpatch_symbol_init();
    module_init();
    syscall_init();

    hook_err_t rc = 0;

    unsigned long panic_addr = patch_config->panic;
    logkd("panic addr: %llx\n", panic_addr);
    if (panic_addr) {
        rc = hook_wrap12((void *)panic_addr, before_panic, 0, 0);
        log_boot("hook panic rc: %d\n", rc);
    }
    if (rc) return rc;

    extra_event_init(EXTRA_EVENT_PAGING_INIT);

    /* rest_init or cgroup_init */
    unsigned long init_addr = patch_config->rest_init;
    if (!init_addr) init_addr = patch_config->cgroup_init;
    if (init_addr) {
        rc = hook_wrap4((void *)init_addr, before_rest_init, 0, (void *)init_addr);
        log_boot("hook rest_init rc: %d\n", rc);
    }
    if (rc) return rc;

    /* kernel_init */
    unsigned long kernel_init_addr = patch_config->kernel_init;
    if (kernel_init_addr) {
        rc = hook_wrap4((void *)kernel_init_addr, before_kernel_init, after_kernel_init, 0);
        log_boot("hook kernel_init rc: %d\n", rc);
    }
    if (rc) return rc;

    unsigned long free_init_pages_addr = kallsyms_lookup_name("free_init_pages");
    if (free_init_pages_addr) {
        x86_set_memory_rwx = (typeof(x86_set_memory_rwx))kallsyms_lookup_name("set_memory_rwx");
        x86_set_memory_rw = (typeof(x86_set_memory_rw))kallsyms_lookup_name("set_memory_rw");
        x86_set_memory_x = (typeof(x86_set_memory_x))kallsyms_lookup_name("set_memory_x");
        void *backup = 0;
        rc = hook((void *)free_init_pages_addr, x86_free_init_pages, &backup);
        if (!rc) free_init_pages_origin = (typeof(free_init_pages_origin))backup;
        log_boot("hook free_init_pages rc: %d, memory setters %d/%d/%d\n", rc, x86_set_memory_rwx != 0,
                 x86_set_memory_rw != 0, x86_set_memory_x != 0);
    }
    if (rc) return rc;

    unsigned long set_memory_ro_addr = kallsyms_lookup_name("set_memory_ro");
    if (set_memory_ro_addr) {
        void *backup = 0;
        rc = hook((void *)set_memory_ro_addr, x86_set_memory_ro_guard, &backup);
        if (!rc) x86_set_memory_ro_origin = (typeof(x86_set_memory_ro_origin))backup;
        log_boot("hook set_memory_ro rc: %d\n", rc);
    }
    if (rc) return rc;

    unsigned long set_memory_nx_addr = kallsyms_lookup_name("set_memory_nx");
    if (set_memory_nx_addr) {
        void *backup = 0;
        rc = hook((void *)set_memory_nx_addr, x86_set_memory_nx_guard, &backup);
        if (!rc) x86_set_memory_nx_origin = (typeof(x86_set_memory_nx_origin))backup;
        log_boot("hook set_memory_nx rc: %d\n", rc);
    }
    if (rc) return rc;

    unsigned long set_memory_np_addr = kallsyms_lookup_name("set_memory_np");
    if (set_memory_np_addr) {
        void *backup = 0;
        rc = hook((void *)set_memory_np_addr, x86_set_memory_np_guard, &backup);
        if (!rc) x86_set_memory_np_origin = (typeof(x86_set_memory_np_origin))backup;
        log_boot("hook set_memory_np rc: %d\n", rc);
    }
    if (rc) return rc;

    unsigned long set_memory_rox_addr = kallsyms_lookup_name("set_memory_rox");
    if (set_memory_rox_addr) {
        void *backup = 0;
        rc = hook((void *)set_memory_rox_addr, x86_set_memory_rox_guard, &backup);
        if (!rc) x86_set_memory_rox_origin = (typeof(x86_set_memory_rox_origin))backup;
        log_boot("hook set_memory_rox rc: %d\n", rc);
    }

    unsigned long set_memory_np_noalias_addr = kallsyms_lookup_name("set_memory_np_noalias");
    if (set_memory_np_noalias_addr) {
        void *backup = 0;
        rc = hook((void *)set_memory_np_noalias_addr, x86_set_memory_np_noalias_guard, &backup);
        if (!rc) x86_set_memory_np_noalias_origin = (typeof(x86_set_memory_np_noalias_origin))backup;
        log_boot("hook set_memory_np_noalias rc: %d\n", rc);
    }

    unsigned long change_page_attr_addr = kallsyms_lookup_name("change_page_attr_set_clr");
    if (change_page_attr_addr) {
        void *backup = 0;
        rc = hook((void *)change_page_attr_addr, x86_change_page_attr_guard, &backup);
        if (!rc) x86_change_page_attr_origin = (typeof(x86_change_page_attr_origin))backup;
        log_boot("hook change_page_attr_set_clr rc: %d\n", rc);
    }
    if (rc) return rc;

    unsigned long free_kernel_image_addr = kallsyms_lookup_name("free_kernel_image_pages");
    if (free_kernel_image_addr) {
        rc = hook_wrap4((void *)free_kernel_image_addr, 0, after_free_kernel_image_pages, 0);
        log_boot("hook free_kernel_image_pages rc: %d\n", rc);
    }

    log_boot("payload preserve extent: %llx-%llx\n", _kp_region_start, _kp_region_end);
    return rc;
}
