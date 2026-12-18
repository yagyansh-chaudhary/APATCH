/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * Copyright (C) 2023 bmax121. All Rights Reserved.
 * Native i386 authenticated supercall implementation.
 */

#include <ktypes.h>
#include <uapi/scdefs.h>
#include <hook.h>
#include <common.h>
#include <log.h>
#include <predata.h>
#include <pgtable_x86_32.h>
#include <linux/syscall.h>
#include <uapi/asm-generic/errno.h>
#include <linux/uaccess.h>
#include <linux/cred.h>
#include <asm/current.h>
#include <linux/string.h>
#include <linux/pid.h>
#include <linux/sched.h>
#include <linux/security.h>
#include <linux/kernel.h>
#include <linux/rcupdate.h>
#include <syscall.h>
#include <accctl.h>
#include <module.h>
#include <kputils.h>
#include <linux/err.h>
#include <linux/slab.h>
#include <symbol.h>
#include <kallsyms.h>
#include <linux/random.h>
#include <sucompat.h>
#include <kstorage.h>
#include <userd.h>

#define MAX_KEY_LEN 128
#define KPM_LIST_BUF_LEN 4096
#define KPM_INFO_BUF_LEN 2048

#include <linux/umh.h>

/* The KPM list root is shared with module-x86_32/module.c. Traversal below
 * mirrors its RCU read-side convention but keeps all formatting bounded. */
extern struct module modules;

static long call_test(long arg1, long arg2, long arg3)
{
    (void)arg1;
    (void)arg2;
    (void)arg3;
    return 0;
}

static long call_bootlog(void)
{
    print_bootlog();
    return 0;
}

static long call_panic(void)
{
    unsigned long panic_addr = kallsyms_lookup_name("panic");
    if (!panic_addr) return -ENOSYS;
    ((void (*)(const char *fmt, ...))panic_addr)("!!!! kernel_patch panic !!!!");
    return 0;
}

static long call_klog(const char __user *arg1)
{
    if (!arg1) return -EINVAL;
    char buf[1024] = { 0 };
    long len = compat_strncpy_from_user(buf, arg1, sizeof(buf));
    if (len <= 0) return -EINVAL;
    if (len >= (long)sizeof(buf) && buf[sizeof(buf) - 1]) return -E2BIG;
    buf[sizeof(buf) - 1] = '\0';
    logki("user log: %s", buf);
    return 0;
}

static long call_buildtime(char __user *out_buildtime, int u_len)
{
    if (!out_buildtime || u_len <= 0) return -EINVAL;
    const char *buildtime = get_build_time();
    int len = strlen(buildtime);
    if (len >= u_len) return -ENOBUFS;
    int rc = compat_copy_to_user(out_buildtime, buildtime, len + 1);
    return rc == len + 1 ? rc : -EFAULT;
}

static long call_kpm_load(const char __user *arg1, const char *__user arg2, void *__user reserved)
{
    if (!arg1) return -EINVAL;
    char path[1024] = { 0 };
    char args[KPM_ARGS_LEN] = { 0 };
    long pathlen = compat_strncpy_from_user(path, arg1, sizeof(path));
    if (pathlen <= 0) return -EINVAL;
    if (pathlen >= (long)sizeof(path) && path[sizeof(path) - 1]) return -E2BIG;
    long arglen = arg2 ? compat_strncpy_from_user(args, arg2, sizeof(args)) : 0;
    if (arglen < 0) return arglen;
    return load_module_path(path, arglen > 0 ? args : 0, reserved);
}

static long call_kpm_control(const char __user *arg1, const char *__user arg2, void *__user out_msg, int outlen)
{
    if (!arg1 || outlen < 0 || (outlen > 0 && !out_msg)) return -EINVAL;
    char name[KPM_NAME_LEN] = { 0 };
    char args[KPM_ARGS_LEN] = { 0 };
    long namelen = compat_strncpy_from_user(name, arg1, sizeof(name));
    if (namelen <= 0) return -EINVAL;
    if (namelen >= (long)sizeof(name) && name[sizeof(name) - 1]) return -E2BIG;
    long arglen = arg2 ? compat_strncpy_from_user(args, arg2, sizeof(args)) : 0;
    if (arglen < 0) return arglen;
    return module_control0(name, arglen > 0 ? args : 0, out_msg, outlen);
}

static long call_kpm_unload(const char *__user arg1, void *__user reserved)
{
    if (!arg1) return -EINVAL;
    char name[KPM_NAME_LEN] = { 0 };
    long len = compat_strncpy_from_user(name, arg1, sizeof(name));
    if (len <= 0) return -EINVAL;
    if (len >= (long)sizeof(name) && name[sizeof(name) - 1]) return -E2BIG;
    return unload_module(name, reserved);
}

static long call_kpm_nums(void)
{
    return get_module_nums();
}

static int list_modules_safe(char *out_names, int size)
{
    if (!out_names || size <= 0) return -EINVAL;
    out_names[0] = '\0';

    int off = 0;
    int result = 0;
    rcu_read_lock();
    struct module *pos;
    list_for_each_entry(pos, &modules.list, list)
    {
        int remaining = size - off;
        if (remaining <= 1) {
            result = -ENOBUFS;
            break;
        }
        int written = snprintf(out_names + off, remaining, "%s\n", pos->info.name);
        if (written < 0) {
            result = written;
            break;
        }
        if (written >= remaining) {
            result = -ENOBUFS;
            break;
        }
        off += written;
    }
    if (!result && off > 0) out_names[off - 1] = '\0';
    rcu_read_unlock();
    return result ? result : off;
}

static int get_module_info_safe(const char *name, char *out_info, int size)
{
    if (!name || !out_info || size <= 0) return -EINVAL;

    int result = 0;
    rcu_read_lock();
    struct module *mod = find_module(name);
    if (!mod) {
        result = -ENOENT;
        goto out;
    }

    int sz = snprintf(out_info, size,
                      "name=%s\n"
                      "version=%s\n"
                      "license=%s\n"
                      "author=%s\n"
                      "description=%s\n"
                      "args=%s\n",
                      mod->info.name, mod->info.version, mod->info.license, mod->info.author, mod->info.description,
                      mod->args ? mod->args : "");
    if (sz < 0) {
        result = sz;
        goto out;
    }
    if (sz < size) {
        int tail = snprintf(out_info + sz, size - sz,
                            "load_event=%s\n"
                            "load_source=%s\n",
                            mod->load_event, mod->load_source);
        if (tail < 0) {
            result = tail;
            goto out;
        }
        sz += tail;
    }
    out_info[size - 1] = '\0';
    result = sz;
out:
    rcu_read_unlock();
    return result;
}

static long call_kpm_list(char *__user names, int len)
{
    if (!names || len <= 0) return -EINVAL;

    /* Format into a bounded kernel buffer first; never let module metadata or
     * a short user buffer turn into an out-of-bounds write. */
    char buf[KPM_LIST_BUF_LEN] = { 0 };
    int sz = list_modules_safe(buf, sizeof(buf));
    if (sz < 0) return sz;
    if (sz >= (int)sizeof(buf)) return -ENOBUFS;
    if (sz > len) return -ENOBUFS;

    int copy_len = sz > 0 ? sz : 1;
    int rc = compat_copy_to_user(names, buf, copy_len);
    return rc == copy_len ? sz : -EFAULT;
}

static long call_kpm_info(const char *__user uname, char *__user out_info, int out_len)
{
    if (!uname || !out_info || out_len <= 0) return -EINVAL;

    char name[KPM_NAME_LEN] = { 0 };
    int len = compat_strncpy_from_user(name, uname, sizeof(name));
    if (len <= 0) return -EINVAL;
    if (len >= (long)sizeof(name) && name[sizeof(name) - 1]) return -E2BIG;

    char buf[KPM_INFO_BUF_LEN] = { 0 };
    int sz = get_module_info_safe(name, buf, sizeof(buf));
    if (sz < 0) return sz;
    if (sz >= (int)sizeof(buf) || sz > out_len) return -ENOBUFS;
    if (!sz) return 0;

    int rc = compat_copy_to_user(out_info, buf, sz);
    return rc == sz ? sz : -EFAULT;
}

static struct su_profile *copy_su_profile(struct su_profile *__user uprofile)
{
    if (!uprofile) return ERR_PTR(-EINVAL);
    struct su_profile *profile = memdup_user(uprofile, sizeof(*profile));
    if (IS_ERR(profile)) return profile;
    if (!profile) return ERR_PTR(-ENOMEM);
    profile->scontext[sizeof(profile->scontext) - 1] = '\0';
    return profile;
}

static long call_su(struct su_profile *__user uprofile)
{
    struct su_profile *profile = copy_su_profile(uprofile);
    if (IS_ERR(profile)) return PTR_ERR(profile);
    int rc = commit_su(profile->to_uid, profile->scontext);
    kvfree(profile);
    return rc;
}

static long call_su_task(pid_t pid, struct su_profile *__user uprofile)
{
    struct su_profile *profile = copy_su_profile(uprofile);
    if (IS_ERR(profile)) return PTR_ERR(profile);
    int rc = task_su(pid, profile->to_uid, profile->scontext);
    kvfree(profile);
    return rc;
}

static long call_skey_get(char *__user out_key, int out_len)
{
    if (!out_key || out_len <= 0) return -EINVAL;
    const char *key = get_superkey();
    int klen = strlen(key);
    if (klen >= out_len) return -ENOBUFS;
    int rc = compat_copy_to_user(out_key, key, klen + 1);
    return rc == klen + 1 ? rc : -EFAULT;
}

static long call_skey_set(const char *__user new_key)
{
    if (!new_key) return -EINVAL;
    char buf[SUPER_KEY_LEN] = { 0 };
    int len = compat_strncpy_from_user(buf, new_key, sizeof(buf));
    if (len <= 0) return -EINVAL;
    if (len >= SUPER_KEY_LEN && buf[SUPER_KEY_LEN - 1]) return -E2BIG;
    buf[SUPER_KEY_LEN - 1] = '\0';
    reset_superkey(buf);
    return 0;
}

static long call_skey_root_enable(int enable)
{
    enable_auth_root_key(enable);
    return 0;
}

static long call_grant_uid(struct su_profile *__user uprofile)
{
    struct su_profile *profile = copy_su_profile(uprofile);
    if (IS_ERR(profile)) return PTR_ERR(profile);
    int rc = su_add_allow_uid(profile->uid, profile->to_uid, profile->scontext);
    kvfree(profile);
    return rc;
}

static long call_revoke_uid(uid_t uid)
{
    return su_remove_allow_uid(uid);
}

static long call_su_allow_uid_nums(void)
{
    return su_allow_uid_nums();
}

#ifdef ANDROID
extern int android_is_safe_mode;
static long call_su_get_safemode(void)
{
    int result = android_is_safe_mode;
    logkfd("[call_su_get_safemode] %d\n", result);
    return result;
}

extern int load_ap_package_config(void);
static long call_ap_load_package_config(void)
{
    int result = load_ap_package_config();
    logkfd("[call_ap_load_package_config] loaded %d entries\n", result);
    return result;
}
#endif

static long call_su_list_allow_uid(uid_t *__user uids, int num)
{
    if (num < 0 || (num > 0 && !uids)) return -EINVAL;
    return su_allow_uids(1, uids, num);
}

static long call_su_allow_uid_profile(uid_t uid, struct su_profile *__user uprofile)
{
    if (!uprofile) return -EINVAL;
    return su_allow_uid_profile(1, uid, uprofile);
}

static long call_reset_su_path(const char *__user upath)
{
    if (!upath) return -EINVAL;
    const char *path = strndup_user(upath, SU_PATH_MAX_LEN);
    if (IS_ERR(path)) return PTR_ERR(path);
    /* su_reset_path retains the allocated path on success. */
    return su_reset_path(path);
}

static long call_su_get_path(char *__user ubuf, int buf_len)
{
    if (!ubuf || buf_len <= 0) return -EINVAL;
    const char *path = su_get_path();
    int len = strlen(path);
    if (buf_len <= len) return -ENOBUFS;
    int rc = compat_copy_to_user(ubuf, path, len + 1);
    return rc == len + 1 ? rc : -EFAULT;
}

static long call_su_get_allow_sctx(char *__user usctx, int ulen)
{
    if (!usctx || ulen <= 0) return -EINVAL;
    int len = strlen(all_allow_sctx);
    if (ulen <= len) return -ENOBUFS;
    int rc = compat_copy_to_user(usctx, all_allow_sctx, len + 1);
    return rc == len + 1 ? rc : -EFAULT;
}

static long call_su_set_allow_sctx(const char *__user usctx)
{
    if (!usctx) return -EINVAL;
    char buf[SUPERCALL_SCONTEXT_LEN] = { 0 };
    int len = compat_strncpy_from_user(buf, usctx, sizeof(buf));
    if (len < 0) return len;
    if (len >= SUPERCALL_SCONTEXT_LEN && buf[SUPERCALL_SCONTEXT_LEN - 1]) return -E2BIG;
    buf[SUPERCALL_SCONTEXT_LEN - 1] = '\0';
    return set_all_allow_sctx(buf);
}

/* i386 has only four payload registers after key and ver/cmd. The x86_64
 * offset/dlen pair packed into a 64-bit a4 therefore uses a two-u32 user
 * structure on i386; all owned userspace headers use the same arch guard. */
struct i386_kstorage_range
{
    int32_t offset;
    int32_t dlen;
};

static long copy_kstorage_range(const struct i386_kstorage_range *__user urange,
                                struct i386_kstorage_range *range)
{
    if (!urange || !range) return -EINVAL;
    struct i386_kstorage_range *copy = memdup_user(urange, sizeof(*copy));
    if (IS_ERR(copy)) return PTR_ERR(copy);
    if (!copy) return -ENOMEM;
    *range = *copy;
    kvfree(copy);
    if (range->offset < 0 || range->dlen < 0) return -EINVAL;
    return 0;
}

static long call_kstorage_read(int gid, long did, void *out_data,
                               const struct i386_kstorage_range *__user urange)
{
    struct i386_kstorage_range range;
    int rc = copy_kstorage_range(urange, &range);
    if (rc) return rc;
    if (range.dlen > 0 && !out_data) return -EINVAL;
    return read_kstorage(gid, did, out_data, range.offset, range.dlen, true);
}

static long call_kstorage_write(int gid, long did, void *data,
                                const struct i386_kstorage_range *__user urange)
{
    struct i386_kstorage_range range;
    int rc = copy_kstorage_range(urange, &range);
    if (rc) return rc;
    if (range.dlen > 0 && !data) return -EINVAL;
    return write_kstorage(gid, did, data, range.offset, range.dlen, true);
}

static long call_list_kstorage_ids(int gid, long *__user ids, int ids_len)
{
    if (ids_len < 0 || (ids_len > 0 && !ids)) return -EINVAL;
    return list_kstorage_ids(gid, ids, ids_len, true);
}

static long call_kstorage_remove(int gid, long did)
{
    return remove_kstorage(gid, did);
}

static long supercall(int is_authed, long cmd, long arg1, long arg2, long arg3, long arg4)
{
    switch (cmd) {
    case SUPERCALL_HELLO:
        logki(SUPERCALL_HELLO_ECHO "\n");
        return SUPERCALL_HELLO_MAGIC;
    case SUPERCALL_KLOG:
        return call_klog((const char *__user)(uintptr_t)arg1);
    case SUPERCALL_KERNELPATCH_VER:
        return kpver;
    case SUPERCALL_KERNEL_VER:
        return kver;
    case SUPERCALL_BUILD_TIME:
        return call_buildtime((char *__user)(uintptr_t)arg1, (int)arg2);
#ifdef ANDROID
    case SUPERCALL_AP_LOAD_PACKAGE_CONFIG:
        return call_ap_load_package_config();
#endif
    }

    /* These commands require a trusted caller (valid key, manager, or an SU
     * allowed uid), but not necessarily the manager-only superkey. */
    switch (cmd) {
    case SUPERCALL_SU:
        return call_su((struct su_profile *__user)(uintptr_t)arg1);
    case SUPERCALL_SU_TASK:
        return call_su_task((pid_t)arg1, (struct su_profile *__user)(uintptr_t)arg2);
    case SUPERCALL_SU_GRANT_UID:
        return call_grant_uid((struct su_profile *__user)(uintptr_t)arg1);
    case SUPERCALL_SU_REVOKE_UID:
        return call_revoke_uid((uid_t)arg1);
    case SUPERCALL_SU_NUMS:
        return call_su_allow_uid_nums();
    case SUPERCALL_SU_LIST:
        return call_su_list_allow_uid((uid_t *__user)(uintptr_t)arg1, (int)arg2);
    case SUPERCALL_SU_PROFILE:
        return call_su_allow_uid_profile((uid_t)arg1, (struct su_profile *__user)(uintptr_t)arg2);
    case SUPERCALL_SU_RESET_PATH:
        return call_reset_su_path((const char *__user)(uintptr_t)arg1);
    case SUPERCALL_SU_GET_PATH:
        return call_su_get_path((char *__user)(uintptr_t)arg1, (int)arg2);
    case SUPERCALL_SU_GET_ALLOW_SCTX:
        return call_su_get_allow_sctx((char *__user)(uintptr_t)arg1, (int)arg2);
    case SUPERCALL_SU_SET_ALLOW_SCTX:
        return call_su_set_allow_sctx((const char *__user)(uintptr_t)arg1);
    case SUPERCALL_KSTORAGE_READ:
        return call_kstorage_read((int)arg1, arg2, (void *)(uintptr_t)arg3,
                                  (const struct i386_kstorage_range *__user)(uintptr_t)arg4);
    case SUPERCALL_KSTORAGE_WRITE:
        return call_kstorage_write((int)arg1, arg2, (void *)(uintptr_t)arg3,
                                   (const struct i386_kstorage_range *__user)(uintptr_t)arg4);
    case SUPERCALL_KSTORAGE_LIST_IDS:
        return call_list_kstorage_ids((int)arg1, (long *__user)(uintptr_t)arg2, (int)arg3);
    case SUPERCALL_KSTORAGE_REMOVE:
        return call_kstorage_remove((int)arg1, arg2);
    case SUPERCALL_CONTROL_FEATURE:
        return kp_control_feature_sc((const char *__user)(uintptr_t)arg1, (int)arg2);
#ifdef ANDROID
    case SUPERCALL_SU_GET_SAFEMODE:
        return call_su_get_safemode();
#endif
    default:
        break;
    }

    switch (cmd) {
    case SUPERCALL_BOOTLOG:
        return call_bootlog();
    case SUPERCALL_PANIC:
        return call_panic();
    case SUPERCALL_TEST:
        return call_test(arg1, arg2, arg3);
    default:
        break;
    }

    if (!is_authed) return -EPERM;

    switch (cmd) {
    case SUPERCALL_SKEY_GET:
        return call_skey_get((char *__user)(uintptr_t)arg1, (int)arg2);
    case SUPERCALL_SKEY_SET:
        return call_skey_set((const char *__user)(uintptr_t)arg1);
    case SUPERCALL_SKEY_ROOT_ENABLE:
        return call_skey_root_enable((int)arg1);
    case SUPERCALL_KPM_LOAD:
        return call_kpm_load((const char *__user)(uintptr_t)arg1, (const char *__user)(uintptr_t)arg2,
                             (void *__user)(uintptr_t)arg3);
    case SUPERCALL_KPM_UNLOAD:
        return call_kpm_unload((const char *__user)(uintptr_t)arg1, (void *__user)(uintptr_t)arg2);
    case SUPERCALL_KPM_CONTROL:
        return call_kpm_control((const char *__user)(uintptr_t)arg1, (const char *__user)(uintptr_t)arg2,
                                (void *__user)(uintptr_t)arg3, (int)arg4);
    case SUPERCALL_KPM_NUMS:
        return call_kpm_nums();
    case SUPERCALL_KPM_LIST:
        return call_kpm_list((char *__user)(uintptr_t)arg1, (int)arg2);
    case SUPERCALL_KPM_INFO:
        return call_kpm_info((const char *__user)(uintptr_t)arg1, (char *__user)(uintptr_t)arg2, (int)arg3);
    default:
        return -ENOSYS;
    }
}

static void before(hook_fargs6_t *args, void *udata)
{
    (void)udata;
    uid_t uid = current_uid();
    if (get_ap_mod_exclude(uid)) return;

    int is_trusted_caller = 0;
    int is_authed = 0;
    if (has_preset_superkey()) {
        const char *__user key_user = (const char *__user)(uintptr_t)syscall_argn(args, 0);
        char key[MAX_KEY_LEN] = { 0 };
        long len = compat_strncpy_from_user(key, key_user, MAX_KEY_LEN);
        if (len <= 0) return;
        key[MAX_KEY_LEN - 1] = '\0';
        is_authed = !auth_superkey(key);
        is_trusted_caller = is_authed;
    }

    if (is_trusted_manager_uid(uid)) {
        is_trusted_caller = 1;
        is_authed = 1;
    } else if (is_su_allow_uid(uid)) {
        is_trusted_caller = 1;
    }
    if (!is_trusted_caller) return;

    /* i386 syscall arguments are u32 slots. Packing the KernelPatch version
     * above bit 32 would consume an extra vararg slot and shift every payload
     * argument, so userspace sends only marker + command in ECX. */
    uint32_t ver_xx_cmd = (uint32_t)syscall_argn(args, 1);
    if ((ver_xx_cmd & 0xFFFF0000u) != 0x11580000u) return;

    long cmd = ver_xx_cmd & 0xFFFFu;
    if (cmd < SUPERCALL_HELLO || cmd > SUPERCALL_MAX) return;

    long a1 = (long)(uint32_t)syscall_argn(args, 2);
    long a2 = (long)(uint32_t)syscall_argn(args, 3);
    long a3 = (long)(uint32_t)syscall_argn(args, 4);
    long a4 = (long)(uint32_t)syscall_argn(args, 5);

    args->skip_origin = 1;
    args->ret = (uint32_t)supercall(is_authed, cmd, a1, a2, a3, a4);
}

int supercall_install(void)
{
    /* __NR_supercall is native i386 truncate (92). Six arguments are key,
     * ver/cmd, and a1..a4 in EBX, ECX, EDX, ESI, EDI, EBP respectively. */
    hook_err_t err = hook_syscalln_override(__NR_supercall, 6, before, 0, 0);
    if (err) log_boot("install i386 supercall hook error: %d\n", err);
    return err;
}
KP_EXPORT_SYMBOL(supercall_install);
