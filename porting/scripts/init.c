/* init.c - minimal static /init for the QEMU boot-test initramfs.
 *
 * Boots on any x86_64 kernel with CONFIG_BLK_DEV_INITRD + RD_GZIP.
 * Prints a banner, runs the APatch supercall smoke test
 *   syscall(76, "port-superkey-1158", ver_and_cmd(SUPERCALL_HELLO))
 * prints the raw return value in hex (and errno on -1), then powers the
 * VM off cleanly via reboot(RB_POWER_OFF) so QEMU exits by itself.
 *
 * Encoding (from porting/scripts/supercall_userspace_test.c, which mirrors
 * KernelPatch uapi/scdefs.h):
 *   __NR_supercall x86_64 = 76
 *   ver_and_cmd = (kp_version << 32) | (0x1158 << 16) | (cmd & 0xFFFF)
 *   kp_version  = (MAJOR<<16)+(MINOR<<8)+PATCH = 0x000d09 for 0.13.9
 *   SUPERCALL_HELLO = 0x1000, success magic = 0x11581158
 *
 * Build: gcc -static -O2 -o init init.c
 */

#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <sys/syscall.h>
#include <sys/reboot.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/types.h>

#define MAJOR 0
#define MINOR 13
#define PATCH 9

#define SUPERCALL_HELLO       0x1000
#define SUPERCALL_HELLO_MAGIC 0x11581158L

#if defined(__x86_64__)
#define __NR_supercall 76
#elif defined(__i386__)
#define __NR_supercall 92
#elif defined(__aarch64__)
#define __NR_supercall 45
#else
#error "unsupported architecture"
#endif

static long ver_and_cmd(long cmd)
{
    unsigned int version_code = (MAJOR << 16) + (MINOR << 8) + PATCH;
    return ((long)version_code << 32) | (0x1158L << 16) | (cmd & 0xFFFF);
}

int main(void)
{
    /* Best-effort mounts so /proc and /sys exist; ignore failures. */
    mkdir("/proc", 0755);
    mkdir("/sys", 0755);
    mkdir("/dev", 0755);
    mount("proc", "/proc", "proc", 0, NULL);
    mount("sysfs", "/sys", "sysfs", 0, NULL);
    mount("devtmpfs", "/dev", "devtmpfs", 0, NULL);

    /* Make sure stdout is line-buffered to the serial console. */
    setvbuf(stdout, NULL, _IOLBF, 0);

    printf("\n");
    printf("==========================================================\n");
    printf(" APATCH port boot-test init (static /init)\n");
    printf(" arch: x86_64  __NR_supercall=%d\n", __NR_supercall);
    printf("==========================================================\n");

    const char *key = "port-superkey-1158";
    long vc = ver_and_cmd(SUPERCALL_HELLO);
    printf("supercall: key=\"%s\" cmd=0x%x ver_and_cmd=0x%lx\n",
           key, SUPERCALL_HELLO, vc);

    errno = 0;
    long ret = syscall(__NR_supercall, key, vc);
    if (ret == -1) {
        printf("supercall result: ret=-1 errno=%d (%s) -> 0x%lx\n",
               errno, strerror(errno), (unsigned long)(long)-errno);
        printf("EXPECTED on a STOCK (unpatched) kernel: ENOSYS (38) or ENOENT (2)\n");
    } else {
        printf("supercall result: ret=0x%lx\n", (unsigned long)ret);
        if (ret == SUPERCALL_HELLO_MAGIC)
            printf("OK: got SUPERCALL_HELLO_MAGIC 0x%lx - KernelPatch IS installed\n",
                   SUPERCALL_HELLO_MAGIC);
        else
            printf("unexpected return (expected 0x%lx on a patched kernel)\n",
                   SUPERCALL_HELLO_MAGIC);
    }

    printf("init: powering off (reboot(RB_POWER_OFF))\n");
    fflush(stdout);
    sync();
    reboot(RB_POWER_OFF);

    /* If reboot() somehow returns, exit so the kernel panics ("init exited")
       and -no-reboot/panic=-1 terminates QEMU anyway. */
    printf("init: reboot() returned, exiting\n");
    return 0;
}
