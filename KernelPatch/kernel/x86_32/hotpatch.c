/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * x86_32 text patching shim. Mirrors x86/hotpatch.c.
 */

#include <hotpatch.h>
#include <log.h>
#include <symbol.h>

extern void x86_write_text(uint32_t addr, const void *bytes, int len);

int hotpatch_init()
{
    /* nothing to prepare on x86_32 */
    return 0;
}

void hotpatch_symbol_init()
{
    /* no break-hook machinery to resolve on x86_32 */
}

/* arm64 base/hook.c calls hotpatch(addrs, insts, num) with per-instruction
 * entries; the x86 engine does not use it. Provide the symbol for the few
 * call sites that might reference it. */
int hotpatch(void *addrs[], uint32_t values[], int cnt)
{
    (void)addrs; (void)values; (void)cnt;
    return 0;
}
KP_EXPORT_SYMBOL(hotpatch);

/* Apply single hotpatch without sync */
int hotpatch_nosync(void *addr, uint32_t value)
{
    (void)addr; (void)value;
    return 0;
}
KP_EXPORT_SYMBOL(hotpatch_nosync);
