/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * Copyright (C) 2023 bmax121. All Rights Reserved.
 * x86_64 variant: test functions
 */

#include <ktypes.h>
#include <uapi/scdefs.h>
#include <symbol.h>
#include <log.h>
#include <predata.h>
#include <sucompat.h>
#include <accctl.h>
#include <kstorage.h>

/* Test function for x86_64 */
void kp_test(void)
{
    logki("x86_64: kp_test called\n");
}

KP_EXPORT_SYMBOL(kp_test);

/* Test function called from supercmd */
void test(void)
{
    logki("x86_64: test called from supercmd\n");
}
