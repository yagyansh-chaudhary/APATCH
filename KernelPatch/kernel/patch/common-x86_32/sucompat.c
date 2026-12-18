/* SPDX-License-Identifier: GPL-2.0-or-later */
/* 
 * Copyright (C) 2023 bmax121. All Rights Reserved.
 * x86_32 variant of sucompat.c - stub implementation
 */

#include <linux/list.h>
#include <ktypes.h>
#include <compiler.h>
#include <stdbool.h>
#include <linux/syscall.h>
#include <ksyms.h>
#include <hook.h>
#include <linux/fs.h>
#include <linux/uaccess.h>
#include <stdbool.h>
#include <asm/current.h>
#include <linux/cred.h>
#include <linux/sched.h>
#include <uapi/scdefs.h>
#include <kputils.h>
#include <linux/ptrace.h>
#include <accctl.h>
#include <linux/string.h>
#include <linux/err.h>
#include <uapi/asm-generic/errno.h>
#include <taskob.h>
#include <linux/kernel.h>
#include <linux/rculist.h>
#include <linux/slab.h>
#include <linux/spinlock.h>
#include <syscall.h>
#include <predata.h>
#include <kconfig.h>
#include <linux/vmalloc.h>
#include <sucompat.h>
#include <userd.h>
#include <symbol.h>
#include <kallsyms.h>
#include <uapi/linux/limits.h>
#include <kstorage.h>
#include <selinux_hide.h>

const char sh_path[] = SH_PATH;
const char default_su_path[] = SU_PATH;

#ifdef ANDROID
const char legacy_su_path[] = LEGACY_SU_PATH;
const char apd_path[] = APD_PATH;
extern int android_is_safe_mode;
#endif
const char sucompat_file[] = "/data/adb/ap/sucompat";
static const char *current_su_path = 0;

long kp_control_feature_sc(const char __user *uname, int state)
{
    char name[64];
    int len = compat_strncpy_from_user(name, uname, sizeof(name));
    if (len <= 0)
        return -EINVAL;

    if (!strcmp(name, "selinux_hide")) {
        return selinux_hide_control(state);
    }

    if (!strcmp(name, "sucompat_extra") || !strcmp(name, "path_probe")) {
        logkfi("sucompat_extra %s via supercall (x86_32 stub)\n",
               state ? "enabled" : "disabled");
        return 0;
    }

    return -ENOENT;
}
KP_EXPORT_SYMBOL(kp_control_feature_sc);

int is_su_allow_uid(uid_t uid)
{
    (void)uid;
    return 0;
}
KP_EXPORT_SYMBOL(is_su_allow_uid);

int su_add_allow_uid(uid_t uid, uid_t to_uid, const char *scontext)
{
    (void)uid; (void)to_uid; (void)scontext;
    return -EOPNOTSUPP;
}

int su_del_allow_uid(uid_t uid)
{
    (void)uid;
    return -EOPNOTSUPP;
}

int su_get_allow_uid(uid_t uid, char *out_scontext)
{
    (void)uid; (void)out_scontext;
    return -EOPNOTSUPP;
}

int su_enum_allow_uids(char *out_names, int size)
{
    (void)out_names; (void)size;
    return -EOPNOTSUPP;
}

void sucompat_init(void)
{
    log_boot("sucompat_init: stub for x86_32\n");
}
KP_EXPORT_SYMBOL(sucompat_init);

/* Alias with underscore for compatibility */
int su_compat_init(void)
{
    sucompat_init();
    return 0;
}
KP_EXPORT_SYMBOL(su_compat_init);

/* Stub implementations for missing functions used by supercmd.c */
int is_trusted_manager_uid(uid_t uid)
{
    (void)uid;
    return 0;
}
KP_EXPORT_SYMBOL(is_trusted_manager_uid);

/* get_ap_mod_exclude is called by the supercall before-hook; the x86_32
 * sucompat stub keeps no exclude list, so nothing is ever excluded. */
int get_ap_mod_exclude(uid_t uid)
{
    (void)uid;
    return 0;
}
KP_EXPORT_SYMBOL(get_ap_mod_exclude);

int su_allow_uid_profile(int is_user, uid_t uid, struct su_profile *profile)
{
    (void)is_user; (void)uid; (void)profile;
    return -ENOENT;
}
KP_EXPORT_SYMBOL(su_allow_uid_profile);

int su_remove_allow_uid(uid_t uid)
{
    (void)uid;
    return -EOPNOTSUPP;
}
KP_EXPORT_SYMBOL(su_remove_allow_uid);

int su_allow_uids(int is_user, uid_t *out_uids, int out_num)
{
    (void)is_user; (void)out_uids; (void)out_num;
    return -EOPNOTSUPP;
}
KP_EXPORT_SYMBOL(su_allow_uids);

int su_allow_uid_nums(void)
{
    return 0;
}
KP_EXPORT_SYMBOL(su_allow_uid_nums);

int su_reset_path(const char *path)
{
    (void)path;
    return 0;
}
KP_EXPORT_SYMBOL(su_reset_path);

const char *su_get_path(void)
{
    return default_su_path;
}
KP_EXPORT_SYMBOL(su_get_path);

/* test function from test.c */
void test(void)
{
    log_boot("test() called\n");
}
KP_EXPORT_SYMBOL(test);
