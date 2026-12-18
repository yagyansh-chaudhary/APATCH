/* SPDX-License-Identifier: GPL-2.0-or-later */
/* 
 * Copyright (C) 2024 bmax121. All Rights Reserved.
 * x86_32 variant of user_event.c
 */

#include <user_event.h>
#include <userd.h>
#include <baselib.h>
#include <log.h>
#include <predata.h>
#include <sucompat.h>
#include <selinux_hide.h>
#ifdef ANDROID
extern int android_is_safe_mode;
#endif

/* x86_32: extra_event_init_args is not available, use stub */
extern void extra_event_init_args(const char *event, const char *args);

int report_user_event(const char *event, const char *args)
{
    const char *safe_event = event ? event : "";
    const char *safe_args = args ? args : "";

    logki("user report event: %s, args: %s\n", safe_event, safe_args);
    extra_event_init_args(safe_event, safe_args);
    return 0;
}
