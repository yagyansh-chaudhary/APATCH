/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * x86_64 text patching shim. On arm64, base/hotpatch.c implements
 * break-instruction based SMP-safe patching used by its hook engine; the
 * x86_64 engine in kernel/x86/hook.c patches with the CR0.WP bypass
 * directly, so only the API surface patch() calls is provided here.
 *
 * NOTE: x86_write_text is not SMP-safe (no int3 handshake): it must only
 * be used before SMP bring-up (all boot-time hooks qualify) or on code
 * that is quiesced. Boot-time supercall/SU hooks are installed from the
 * rest_init hook, i.e. before secondary CPUs come online.
 */

#include <stdint.h>

extern void x86_write_text(uint64_t addr, const void *bytes, int len);

int hotpatch_init()
{
    /* nothing to prepare on x86_64 */
    return 0;
}

void hotpatch_symbol_init()
{
    /* no break-hook machinery to resolve on x86_64 */
}

/* arm64 base/hook.c calls hotpatch(addrs, insts, num) with per-instruction
 * entries; the x86 engine does not use it. Provide the symbol for the few
 * KPMs that reference it: patch the first entry only. */
void hotpatch(void **addrs, const void *insts, int num)
{
    (void)num;
    if (!addrs || !insts) return;
    x86_write_text((uint64_t)addrs[0], insts, 4);
}
