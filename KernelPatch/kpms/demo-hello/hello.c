/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * demo-hello — minimal KernelPatch Module (KPM) demo.
 *
 * Port note: this file is architecture-neutral; it compiles as a
 * freestanding relocatable ELF for the host/target arch. Build with
 *   make            (uses $CC, default cc  -> native arch)
 *   make x86_64     (explicit -m64 -mcmodel=kernel style x86_64 build)
 *   make x86_32     (explicit -m32 i386 build, needs gcc-multilib / i686 gcc)
 * producing hello.kpm (ET_REL, .kpm.info/.kpm.init/.kpm.ctl0/.kpm.exit
 * sections), loadable via sc_kpm_load() or kptools -M <file> -T kpm.
 */
#include <compiler.h>
#include <kpmodule.h>
#include <common.h>
#include <linux/printk.h>
#include <linux/string.h>
#include <kputils.h>

KPM_NAME("kpm-hello-demo");
KPM_DESCRIPTION("KernelPatch Module Example");
KPM_AUTHOR("bmax121");
KPM_LICENSE("GPL v2");
KPM_VERSION("1.0.0");

static long hello_init(const char *args, const char *event, void *reserved)
{
    pr_info("hello init, event: %s, args: %s\n", event, args);
    pr_info("kernelpatch version: %x\n", kpver);
    return 0;
}

static long hello_control0(const char *args, char *__user out_msg, int outlen)
{
    char echo[64] = "echo: ";
    strncat(echo, args, 48);
    compat_copy_to_user(out_msg, echo, sizeof(echo));
    return 0;
}

static long hello_exit(void *reserved)
{
    pr_info("hello exit\n");
    return 0;
}

KPM_INIT(hello_init);
KPM_CTL0(hello_control0);
KPM_EXIT(hello_exit);
