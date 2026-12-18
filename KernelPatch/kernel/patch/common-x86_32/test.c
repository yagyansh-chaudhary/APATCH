/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * Copyright (C) 2023 bmax121. All Rights Reserved.
 * x86_32 variant: test functions
 */

#include <ktypes.h>
#include <uapi/scdefs.h>
#include <symbol.h>
#include <log.h>
#include <predata.h>
#include <sucompat.h>
#include <accctl.h>
#include <kstorage.h>

/* Test function for x86_32 */
void kp_test(void)
{
    logki("x86_32: kp_test called\n");
}

KP_EXPORT_SYMBOL(kp_test);
