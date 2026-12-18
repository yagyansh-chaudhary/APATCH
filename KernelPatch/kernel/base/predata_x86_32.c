/* SPDX-License-Identifier: GPL-2.0-or-later */
/* 
 * Copyright (C) 2023 bmax121. All Rights Reserved.
 * 32-bit variant of predata.c for x86_32 port
 */

#include <predata.h>
#include <log.h>
#include <sha256.h>
#include <symbol.h>
#include <kconfig.h>
#include <kpmalloc.h>

#include "pgtable_x86_32.h"
#include "baselib.h"
#include "puff/puff.h"

#ifndef CONFIG_X86_32
#error "This file is for x86_32 only"
#endif

/* The payload keeps its header/preset inside the injected blob. Their exact
 * offsets are linker-defined; only the assembly entry is fixed at blob+0. */
extern setup_header_t x86_32_header;
extern setup_preset_t x86_32_setup_preset;
extern uint32_t kver;
extern uint32_t kpver;
extern uint32_t _kp_region_start;
extern uint32_t _kp_region_end;
extern uint32_t _kp_extra_start;
extern uint32_t _kp_extra_end;

static char *superkey = 0;
static char *root_superkey = 0;

struct patch_config *patch_config = 0;
KP_EXPORT_SYMBOL(patch_config);

static const char *kernel_config = 0;
static int kernel_config_size = 0;
static int kconfig_scan_done = 0;
static const char kconfig_no_value[] = "n";
static char kconfig_value_buf[128];

static void ensure_kconfig_loaded(void);

static const char bstr[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";

static uint64_t _rand_next = 1000000007;
static bool enable_root_key = false;
static bool superkey_is_user_set = false;
static bool root_superkey_is_set = false;

int auth_superkey(const char *key)
{
    int rc = 0;
    for (int i = 0; superkey[i]; i++) {
        rc |= (superkey[i] ^ key[i]);
    }
    if (!rc) goto out;

    if (!enable_root_key) goto out;

    BYTE hash[SHA256_BLOCK_SIZE];
    SHA256_CTX ctx;
    sha256_init(&ctx);
    sha256_update(&ctx, (const BYTE *)key, lib_strnlen(key, SUPER_KEY_LEN));
    sha256_final(&ctx, hash);
    int len = SHA256_BLOCK_SIZE > ROOT_SUPER_KEY_HASH_LEN ? ROOT_SUPER_KEY_HASH_LEN : SHA256_BLOCK_SIZE;
    rc = lib_memcmp(root_superkey, hash, len);

    static bool first_time = true;
    if (!rc && first_time) {
        first_time = false;
        reset_superkey(key);
        enable_root_key = false;
    }

out:
    return !!rc;
}

void reset_superkey(const char *key)
{
    lib_strlcpy(superkey, key, SUPER_KEY_LEN);
    /* x86_32: use mfence instead of dsb(ish) */
    asm volatile("mfence" ::: "memory");
}

void enable_auth_root_key(bool enable)
{
    enable_root_key = enable;
}

uint64_t rand_next()
{
    _rand_next = 1103515245 * _rand_next + 12345;
    return _rand_next;
}

const char *get_superkey()
{
    return superkey;
}

const char *get_build_time()
{
    return x86_32_header.compile_time;
}

static const char *skip_config_prefix(const char *name)
{
    return !lib_strncmp(name, "CONFIG_", 7) ? name + 7 : name;
}

static int config_name_eq(const char *line, const char *name, int name_len)
{
    return !lib_strncmp(line, "CONFIG_", 7) && !lib_strncmp(line + 7, name, name_len) && line[7 + name_len] == '=';
}

static const char *find_config_line(const char *name)
{
    const char *cfg = kernel_config;
    const char *end = kernel_config + kernel_config_size;
    int name_len;

    if (!cfg || !name) return 0;

    name = skip_config_prefix(name);
    name_len = lib_strlen(name);
    if (!name_len) return 0;

    while (cfg < end && *cfg) {
        const char *line = cfg;
        const char *next = lib_memchr(line, '\n', end - line);
        if (!next) next = end;

        if (line + 7 + name_len < next && config_name_eq(line, name, name_len)) return line + 7 + name_len + 1;

        cfg = next + 1;
    }

    return 0;
}

static int config_not_set_eq(const char *line, const char *next, const char *name, int name_len)
{
    const char prefix[] = "# CONFIG_";
    const char suffix[] = " is not set";
    int prefix_len = sizeof(prefix) - 1;
    int suffix_len = sizeof(suffix) - 1;

    return next - line == prefix_len + name_len + suffix_len &&
           !lib_strncmp(line, prefix, prefix_len) &&
           !lib_strncmp(line + prefix_len, name, name_len) &&
           !lib_strncmp(line + prefix_len + name_len, suffix, suffix_len);
}

static int config_is_not_set(const char *name)
{
    const char *cfg = kernel_config;
    const char *end = kernel_config + kernel_config_size;
    int name_len;

    if (!cfg || !name) return 0;

    name = skip_config_prefix(name);
    name_len = lib_strlen(name);
    if (!name_len) return 0;

    while (cfg < end && *cfg) {
        const char *line = cfg;
        const char *next = lib_memchr(line, '\n', end - line);
        if (!next) next = end;

        if (config_not_set_eq(line, next, name, name_len)) return 1;

        cfg = next + 1;
    }

    return 0;
}

int kp_kconfig_available(void)
{
    ensure_kconfig_loaded();
    return kernel_config && kernel_config_size > 0;
}
KP_EXPORT_SYMBOL(kp_kconfig_available);

int kp_kconfig_enabled(const char *name)
{
    ensure_kconfig_loaded();
    const char *value = find_config_line(name);

    return value && (*value == 'y' || *value == 'm');
}
KP_EXPORT_SYMBOL(kp_kconfig_enabled);

const char *kp_kconfig_get(const char *name)
{
    ensure_kconfig_loaded();
    const char *value = find_config_line(name);

    if (!value) return kconfig_no_value;
    if (*value == 'y') return "y";
    if (*value == 'm') return "m";
    if (*value == 'n') return "n";

    int i = 0;
    while (i < (int)sizeof(kconfig_value_buf) - 1 && value[i] && value[i] != '\n' && value[i] != '\r') {
        kconfig_value_buf[i] = value[i];
        i++;
    }
    kconfig_value_buf[i] = 0;
    return kconfig_value_buf;
}
KP_EXPORT_SYMBOL(kp_kconfig_get);

/* Simple atoi implementation for x86_32 */
static int lib_atoi(const char *str)
{
    int result = 0;
    int sign = 1;
    
    while (*str == ' ' || *str == '\t' || *str == '\n') str++;
    
    if (*str == '-') {
        sign = -1;
        str++;
    } else if (*str == '+') {
        str++;
    }
    
    while (*str >= '0' && *str <= '9') {
        result = result * 10 + (*str - '0');
        str++;
    }
    
    return result * sign;
}

int kp_kconfig_get_int(const char *name)
{
    ensure_kconfig_loaded();
    const char *value = find_config_line(name);
    if (!value) return 0;
    return lib_atoi(value);
}
KP_EXPORT_SYMBOL(kp_kconfig_get_int);

int kp_kconfig_get_bool(const char *name)
{
    ensure_kconfig_loaded();
    const char *value = find_config_line(name);
    if (!value) return 0;
    return *value == 'y' ? 1 : 0;
}
KP_EXPORT_SYMBOL(kp_kconfig_get_bool);

int find_ikconfig_deflate(const void *data, unsigned long len,
                          const void **deflate_start, unsigned long *deflate_len,
                          unsigned long *out_len)
{
    if (len < 10) return -1;
    const uint8_t *gz = (const uint8_t *)data;
    if (gz[0] != 0x1f || gz[1] != 0x8b || gz[2] != 8) return -1;

    /* Skip gzip header */
    unsigned long i = 10;
    /* FLG byte at offset 3 */
    if (gz[3] & 4) { /* FEXTRA */
        if (i + 2 > len) return -1;
        unsigned long xlen = gz[i] | (gz[i + 1] << 8);
        i += 2 + xlen;
    }
    if (gz[3] & 8) { /* FNAME */
        while (i < len && gz[i]) i++;
        i++;
    }
    if (gz[3] & 16) { /* FCOMMENT */
        while (i < len && gz[i]) i++;
        i++;
    }
    if (gz[3] & 2) { /* FHCRC */
        i += 2;
    }

    if (i >= len) return -1;

    /* Find ISIZE at the end (last 4 bytes) */
    if (len < i + 4) return -1;
    unsigned long isize = gz[len - 4] | (gz[len - 3] << 8) |
                          (gz[len - 2] << 16) | (gz[len - 1] << 24);

    *deflate_start = gz + i;
    *deflate_len = len - i - 4;
    *out_len = isize;
    return 0;
}

static void ensure_kconfig_loaded(void)
{
    if (kernel_config || kconfig_scan_done) return;

    int64_t off = x86_32_setup_preset.kconfig_offset;
    int64_t gz_len = x86_32_setup_preset.kconfig_size;
    kconfig_scan_done = 1;
    if (!off || !gz_len) return;
    if (off < 0 || gz_len < 0 || off > kernel_size || gz_len > kernel_size - off) {
        log_boot("kconfig: bad preset range, off=%lld, size=%lld, kernel=%d\n", off, gz_len, kernel_size);
        return;
    }

    /* Use kernel_va from pgtable_x86_32.h which is uint32_t */
    extern uint32_t kernel_va;
    const uint8_t *gz = (const uint8_t *)(uintptr_t)(kernel_va + (uint32_t)off);
    const void *deflate_start = NULL;
    unsigned long deflate_len = 0, out_len = 0;
    int rc = find_ikconfig_deflate(gz, gz_len, &deflate_start, &deflate_len, &out_len);
    if (rc) {
        log_boot("kconfig: gzip header parse failed, rc=%d\n", rc);
        return;
    }
    if (!deflate_len || !out_len || out_len > (4 * 1024 * 1024)) {
        log_boot("kconfig: bad sizes (deflate=%lu, out=%lu)\n", deflate_len, out_len);
        return;
    }

    char *buf = kp_malloc(out_len + 1);
    if (!buf) {
        log_boot("kconfig: malloc failed for %lu bytes\n", out_len + 1);
        return;
    }

    unsigned long destlen = out_len;
    unsigned long sourcelen = deflate_len;
    rc = puff((unsigned char *)buf, &destlen, deflate_start, &sourcelen);
    if (rc != 0) {
        log_boot("kconfig: puff failed, rc=%d\n", rc);
        kp_free(buf);
        return;
    }

    buf[destlen] = 0;
    kernel_config = buf;
    kernel_config_size = (int32_t)destlen;
    log_boot("kconfig inflated from IKCFG, size: %lu -> %d\n", deflate_len, kernel_config_size);
}

int on_each_extra_item(int (*callback)(const patch_extra_item_t *extra, const char *arg, const void *con, void *udata),
                       void *udata)
{
    int rc = 0;
    uintptr_t item_addr = _kp_extra_start;
    while (item_addr < _kp_extra_end) {
        patch_extra_item_t *item = (patch_extra_item_t *)item_addr;
        if (item->type == EXTRA_TYPE_NONE) break;
        if (lib_memcmp(item->magic, EXTRA_HDR_MAGIC, sizeof(item->magic))) break;
        const char *args = item->args_size > 0 ? (const char *)(item_addr + sizeof(patch_extra_item_t)) : 0;
        const void *con = (void *)(item_addr + sizeof(patch_extra_item_t) + item->args_size);
        rc = callback(item, args, con, udata);
        if (rc) break;
        item_addr += sizeof(patch_extra_item_t);
        item_addr += item->args_size;
        item_addr += item->con_size;
    }
    return rc;
}

int has_preset_superkey()
{
    return superkey_is_user_set || root_superkey_is_set;
}

void predata_init()
{
    superkey = (char *)x86_32_setup_preset.superkey;
    root_superkey = (char *)x86_32_setup_preset.root_superkey;
    superkey_is_user_set = lib_strnlen(superkey, SUPER_KEY_LEN) > 0;
    root_superkey_is_set = *(uint64_t *)root_superkey;
    char *compile_time = x86_32_header.compile_time;

    // RNG
    _rand_next *= kernel_va;
    _rand_next *= kver;
    _rand_next *= kpver;
    _rand_next *= _kp_region_start;
    _rand_next *= _kp_region_end;
    if (*(uint64_t *)compile_time) _rand_next *= *(uint64_t *)compile_time;
    if (*(uint64_t *)(superkey)) _rand_next *= *(uint64_t *)(superkey);
    if (*(uint64_t *)(root_superkey)) _rand_next *= *(uint64_t *)(root_superkey);

    enable_root_key = false;

    // random key
    if (!superkey_is_user_set) {
        enable_root_key = true;
        int len = SUPER_KEY_LEN > 16 ? 16 : SUPER_KEY_LEN;
        len--;
        for (int i = 0; i < len; ++i) {
            uint64_t rand = rand_next() % (sizeof(bstr) - 1);
            superkey[i] = bstr[rand];
        }
    }

    patch_config = &x86_32_setup_preset.patch_config;

    // kconfig is loaded lazily on first kp_kconfig_*() call

    /* setup_preset_t stores flat symbol offsets as uint64_t even on i386.
       Iterating over uintptr_t here would relocate the high and low halves
       independently and corrupt every nonzero patch_config address. */
    uint64_t *fields = (uint64_t *)patch_config;
    const size_t field_count = offsetof(patch_config_t, patch_su_config) / sizeof(uint64_t);
    for (size_t i = 0; i < field_count; i++) {
        if (fields[i]) fields[i] += kernel_va;
    }

    /* x86_32: use mfence instead of dsb(ish) */
    asm volatile("mfence" ::: "memory");
}

/* x86_32: Provide missing symbol exports for the payload */
extern int task_ext_size;
extern uint32_t stack_in_task_offset;
extern uint32_t thread_size;
extern uint32_t x86_pcpu_current_off;
extern void (*printk)(const char *fmt, ...);
extern unsigned long (*kallsyms_lookup_name)(const char *name);
extern void log_boot(const char *fmt, ...);
extern int hook(const void *target, const void *handler, void **orig);
extern void extra_event_init_args(const char *event, const char *args);
extern int compat_copy_to_user(void __user *to, const void *from, int n);
extern int copy_arg_to_user(void __user *to, const void *from, int n);

/* current and get_stack are kernel symbols - provide stubs */
struct task_struct *current = 0;
void *get_stack(struct task_struct *task)
{
    (void)task;
    return 0;
}
KP_EXPORT_SYMBOL(current);
KP_EXPORT_SYMBOL(get_stack);

/* setjmp/longjmp wrappers for puff */
extern int setjmp_32(void *env);
extern void longjmp_32(void *env, int val);

int setjmp(void *env)
{
    return setjmp_32(env);
}
KP_EXPORT_SYMBOL(setjmp);

void longjmp(void *env, int val)
{
    longjmp_32(env, val);
}
KP_EXPORT_SYMBOL(longjmp);

KP_EXPORT_SYMBOL(kernel_va);
KP_EXPORT_SYMBOL(kver);
KP_EXPORT_SYMBOL(kpver);
KP_EXPORT_SYMBOL(_kp_region_start);
KP_EXPORT_SYMBOL(_kp_region_end);
KP_EXPORT_SYMBOL(_kp_extra_start);
KP_EXPORT_SYMBOL(_kp_extra_end);
KP_EXPORT_SYMBOL(task_ext_size);
KP_EXPORT_SYMBOL(stack_in_task_offset);
KP_EXPORT_SYMBOL(thread_size);
KP_EXPORT_SYMBOL(x86_pcpu_current_off);
KP_EXPORT_SYMBOL(printk);
KP_EXPORT_SYMBOL(kallsyms_lookup_name);
KP_EXPORT_SYMBOL(log_boot);
KP_EXPORT_SYMBOL(hook);
KP_EXPORT_SYMBOL(extra_event_init_args);
KP_EXPORT_SYMBOL(compat_copy_to_user);
KP_EXPORT_SYMBOL(copy_arg_to_user);
