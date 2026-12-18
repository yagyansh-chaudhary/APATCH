/* SPDX-License-Identifier: GPL-2.0-or-later */
/* 
 * Copyright (C) 2023 bmax121. All Rights Reserved.
 * x86_32 variant of supercall.c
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
#include <syscall.h>
#include <accctl.h>
#include <module.h>
#include <kputils.h>
#include <linux/err.h>
#include <linux/slab.h>
#include <kputils.h>
#include <predata.h>
#include <symbol.h>
#include <linux/random.h>
#include <sucompat.h>
#include <accctl.h>
#include <kstorage.h>
#ifdef ANDROID
#include <userd.h>
#endif

#define MAX_KEY_LEN 128

#include <linux/umh.h>

static long call_test(long arg1, long arg2, long arg3)
{
    (void)arg1; (void)arg2; (void)arg3;
    return 0;
}

static long call_bootlog()
{
    print_bootlog();
    return 0;
}

static long call_panic()
{
    unsigned long panic_addr = kallsyms_lookup_name("panic");
    ((void (*)(const char *fmt, ...))panic_addr)("!!!! kernel_patch panic !!!!");
    return 0;
}

static long call_klog(const char __user *arg1)
{
    char buf[1024];
    long len = compat_strncpy_from_user(buf, arg1, sizeof(buf));
    if (len <= 0) return -EINVAL;
    if (len > 0) logki("user log: %s", buf);
    return 0;
}

static long call_buildtime(char __user *out_buildtime, int u_len)
{
    const char *buildtime = get_build_time();
    int len = strlen(buildtime);
    if (len >= u_len) return -ENOMEM;
    int rc = compat_copy_to_user(out_buildtime, buildtime, len + 1);
    return rc;
}

static long call_kpm_load(const char __user *arg1, const char *__user arg2, void *__user reserved)
{
    char path[1024], args[KPM_ARGS_LEN];
    long pathlen = compat_strncpy_from_user(path, arg1, sizeof(path));
    if (pathlen <= 0) return -EINVAL;
    long arglen = compat_strncpy_from_user(args, arg2, sizeof(args));
    return load_module_path(path, arglen <= 0 ? 0 : args, reserved);
}

static long call_kpm_control(const char __user *arg1, const char *__user arg2, void *__user out_msg, int outlen)
{
    char name[KPM_NAME_LEN], args[KPM_ARGS_LEN];
    long namelen = compat_strncpy_from_user(name, arg1, sizeof(name));
    if (namelen <= 0) return -EINVAL;
    long arglen = compat_strncpy_from_user(args, arg2, sizeof(args));
    return module_control0(name, arglen <= 0 ? 0 : args, out_msg, outlen);
}

static long call_kpm_unload(const char *__user arg1, void *__user reserved)
{
    char name[KPM_NAME_LEN];
    long len = compat_strncpy_from_user(name, arg1, sizeof(name));
    if (len <= 0) return -EINVAL;
    return unload_module(name, reserved);
}

static long call_kpm_list(char *__user out_names, int size)
{
    return list_modules(out_names, size);
}

static long call_kpm_info(const char *__user arg1, char *__user out_info, int size)
{
    char name[KPM_NAME_LEN];
    long len = compat_strncpy_from_user(name, arg1, sizeof(name));
    if (len <= 0) return -EINVAL;
    return get_module_info(name, out_info, size);
}

/* Supercall command table for x86_32 - using SUPERCALL_ constants from scdefs.h */
struct supercall_cmd {
    int cmd;
    void *handler;
    int nargs;
    const char *name;
};

struct supercall_cmd supercall_cmds[] = {
    { SUPERCALL_TEST, call_test, 3, "test" },
    { SUPERCALL_BOOTLOG, call_bootlog, 0, "bootlog" },
    { SUPERCALL_PANIC, call_panic, 0, "panic" },
    { SUPERCALL_KLOG, call_klog, 1, "klog" },
    { SUPERCALL_BUILD_TIME, call_buildtime, 2, "buildtime" },
    { SUPERCALL_KPM_LOAD, call_kpm_load, 3, "kpm_load" },
    { SUPERCALL_KPM_CONTROL, call_kpm_control, 4, "kpm_control" },
    { SUPERCALL_KPM_UNLOAD, call_kpm_unload, 2, "kpm_unload" },
    { SUPERCALL_KPM_LIST, call_kpm_list, 1, "kpm_list" },
    { SUPERCALL_KPM_INFO, call_kpm_info, 3, "kpm_info" },
    { 0, 0, 0, 0 }
};

int supercall_dispatch(int cmd, long arg1, long arg2, long arg3, long arg4, long arg5)
{
    for (int i = 0; supercall_cmds[i].handler; i++) {
        if (supercall_cmds[i].cmd == cmd) {
            switch (supercall_cmds[i].nargs) {
            case 0:
                return ((long (*)())supercall_cmds[i].handler)();
            case 1:
                return ((long (*)(long))supercall_cmds[i].handler)(arg1);
            case 2:
                return ((long (*)(long, long))supercall_cmds[i].handler)(arg1, arg2);
            case 3:
                return ((long (*)(long, long, long))supercall_cmds[i].handler)(arg1, arg2, arg3);
            case 4:
                return ((long (*)(long, long, long, long))supercall_cmds[i].handler)(arg1, arg2, arg3, arg4);
            case 5:
                return ((long (*)(long, long, long, long, long))supercall_cmds[i].handler)(arg1, arg2, arg3, arg4, arg5);
            }
        }
    }
    return -ENOSYS;
}

int supercall_install(void)
{
    log_boot("supercall_install: x86_32 stub\n");
    return 0;
}
KP_EXPORT_SYMBOL(supercall_install);

