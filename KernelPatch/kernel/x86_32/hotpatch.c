/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * i386 text-patching API.
 *
 * x86_write_text() really writes the requested bytes through the CR0.WP bypass
 * and serializes the local CPU.  It does not implement an SMP int3/stop_machine
 * handshake: callers must be in early boot or have quiesced other CPUs and the
 * patched code.  No routine in this file reports success without a write.
 */

#include <hotpatch.h>
#include <linux/errno.h>
#include <symbol.h>

extern void x86_write_text(uint32_t addr, const void *bytes, int len);

int hotpatch_init()
{
    return 0;
}

void hotpatch_symbol_init()
{
    /* CR0.WP patching needs no kallsyms-resolved helper. */
}

int hotpatch_nosync(void *addr, uint32_t value)
{
    if (!addr) return -EINVAL;
    x86_write_text((uint32_t)(uintptr_t)addr, &value, (int)sizeof(value));
    return 0;
}
KP_EXPORT_SYMBOL(hotpatch_nosync);

int hotpatch(void *addrs[], uint32_t values[], int cnt)
{
    if (cnt <= 0 || !addrs || !values) return -EINVAL;
    for (int i = 0; i < cnt; i++) {
        int rc = hotpatch_nosync(addrs[i], values[i]);
        if (rc) return rc;
    }
    return 0;
}
KP_EXPORT_SYMBOL(hotpatch);
