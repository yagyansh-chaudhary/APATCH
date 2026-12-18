/* SPDX-License-Identifier: GPL-2.0-or-later */
/* 
 * Copyright (C) 2023 bmax121. All Rights Reserved.
 * x86_32 variant of selinux_sepolicy.c - stub implementation
 */

#include <selinux_sepolicy.h>
#include <selinux_hide.h>

#include <ktypes.h>
#include <common.h>
#include <log.h>
#include <ksyms.h>
#include <kallsyms.h>
#include <hook.h>
#include <predata.h>
#include <kputils.h>
#include <baselib.h>
#include <linux/slab.h>
#include <linux/vmalloc.h>
#include <linux/string.h>
#include <linux/err.h>
#include <asm/current.h>
#include <uapi/asm-generic/errno.h>
#include <security/selinux/include/security.h>
#include <security/selinux/include/avc.h>

/* x86_32: SELinux policy copy not implemented, return -EOPNOTSUPP */

int kp_blob_is_clean(void *blob, size_t len)
{
    (void)blob; (void)len;
    logke("kp_blob_is_clean: not implemented for x86_32\n");
    return -EOPNOTSUPP;
}

int kp_capture_policy_load(void)
{
    logke("kp_capture_policy_load: not implemented for x86_32\n");
    return -EOPNOTSUPP;
}

int selinux_sepolicy_boot_init(void)
{
    logke("selinux_sepolicy_boot_init: not implemented for x86_32\n");
    return -EOPNOTSUPP;
}

int selinux_sepolicy_snapshot(void)
{
    logke("selinux_sepolicy_snapshot: not implemented for x86_32\n");
    return -EOPNOTSUPP;
}

bool selinux_sepolicy_backup_ready(void)
{
    return false;
}

u32 selinux_sepolicy_clean_seq(void)
{
    logke("selinux_sepolicy_clean_seq: not implemented for x86_32\n");
    return 0;
}

int selinux_sepolicy_clean_eval_enter(void)
{
    logke("selinux_sepolicy_clean_eval_enter: not implemented for x86_32\n");
    return -EOPNOTSUPP;
}

void selinux_sepolicy_clean_eval_leave(void)
{
    logke("selinux_sepolicy_clean_eval_leave: not implemented for x86_32\n");
}

int before_string_to_context_struct(void *policydb, void *context)
{
    (void)policydb; (void)context;
    logke("before_string_to_context_struct: not implemented for x86_32\n");
    return -EOPNOTSUPP;
}

int before_context_struct_compute_av(void *policydb, void *context)
{
    (void)policydb; (void)context;
    logke("before_context_struct_compute_av: not implemented for x86_32\n");
    return -EOPNOTSUPP;
}

int selinux_sepolicy_init(void)
{
    logke("selinux_sepolicy_init: not implemented for x86_32\n");
    return -EOPNOTSUPP;
}

void selinux_sepolicy_exit(void)
{
    logke("selinux_sepolicy_exit: not implemented for x86_32\n");
}

int selinux_sepolicy_context_to_sid(const char *scontext, u32 scontext_len, u32 *out_sid, gfp_t gfp)
{
    (void)scontext; (void)scontext_len; (void)out_sid; (void)gfp;
    return -EOPNOTSUPP;
}

int selinux_sepolicy_sid_to_context(u32 sid, char **scontext, u32 *scontext_len)
{
    (void)sid; (void)scontext; (void)scontext_len;
    return -EOPNOTSUPP;
}

int selinux_sepolicy_context_str_to_sid(const char *scontext, u32 *out_sid, gfp_t gfp)
{
    (void)scontext; (void)out_sid; (void)gfp;
    return -EOPNOTSUPP;
}

void selinux_sepolicy_compute_av_user(u32 ssid, u32 tsid, u16 tclass, struct av_decision *avd)
{
    (void)ssid; (void)tsid; (void)tclass; (void)avd;
}
