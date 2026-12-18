/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * Userspace supercall smoke test for the APatch x86/x86_64 port.
 *
 * ABI (KernelPatch/kernel/patch/include/uapi/scdefs.h + user supercall.h):
 *   syscall(__NR_supercall, key, ver_and_cmd(key, cmd), ...)
 *   - __NR_supercall: arm64 = 45, x86_64 = 76, i386 = 92
 *   - ver_and_cmd packs (kp_version << 32) | (0x1158 << 16) | (cmd & 0xFFFF)
 *     with kp_version = (MAJOR<<16)+(MINOR<<8)+PATCH = 0x000d09 for 0.13.9
 *   - SUPERCALL_HELLO = 0x1000; on success the kernel returns
 *     SUPERCALL_HELLO_MAGIC (0x11581158) and logs "hello1158".
 *
 * Build:  gcc -O2 -o /tmp/sc_test supercall_userspace_test.c
 * Run:    /tmp/sc_test "port-superkey-1158"   (only on a patched kernel)
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/syscall.h>
#include <errno.h>

/* KernelPatch version 0.13.9 (KernelPatch/version) */
#define MAJOR 0
#define MINOR 13
#define PATCH 9

/* From uapi/scdefs.h */
#define SUPERCALL_HELLO 0x1000
#define SUPERCALL_HELLO_MAGIC 0x11581158L

#if defined(__aarch64__)
#define __NR_supercall 45
#elif defined(__x86_64__)
#define __NR_supercall 76
#elif defined(__i386__)
#define __NR_supercall 92
#else
#error "unsupported architecture for __NR_supercall"
#endif

static long ver_and_cmd(const char *key, long cmd)
{
    (void)key;
    unsigned int version_code = (MAJOR << 16) + (MINOR << 8) + PATCH;
    return ((long)version_code << 32) | (0x1158L << 16) | (cmd & 0xFFFF);
}

int main(int argc, char **argv)
{
    const char *key = (argc > 1) ? argv[1] : "port-superkey-1158";

    printf("arch=%s __NR_supercall=%d key=\"%s\" cmd=0x%x ver_and_cmd=0x%lx\n",
#if defined(__x86_64__)
           "x86_64",
#elif defined(__i386__)
           "i386",
#else
           "arm64",
#endif
           __NR_supercall, key, SUPERCALL_HELLO, ver_and_cmd(key, SUPERCALL_HELLO));

    long ret = syscall(__NR_supercall, key, ver_and_cmd(key, SUPERCALL_HELLO));
    if (ret == -1) {
        printf("supercall failed: errno=%d (%s)\n", errno, strerror(errno));
        return 1;
    }
    printf("supercall returned 0x%lx\n", ret);
    if (ret == SUPERCALL_HELLO_MAGIC) {
        printf("OK: kernel echoed SUPERCALL_HELLO_MAGIC (0x%lx) - KernelPatch is installed\n",
               SUPERCALL_HELLO_MAGIC);
        return 0;
    }
    printf("unexpected return value (expected 0x%lx)\n", SUPERCALL_HELLO_MAGIC);
    return 2;
}
