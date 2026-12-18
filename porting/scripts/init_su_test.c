#define _GNU_SOURCE
#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <sys/reboot.h>
#include <sys/syscall.h>

#define KP_VERSION 0x0d09L
#define SUPERCALL_HELLO 0x1000
#define SUPERCALL_SU 0x1010
#define SUPERCALL_HELLO_MAGIC 0x11581158L
#define SUPERCALL_SCONTEXT_LEN 0x60

struct su_profile
{
    int uid;
    int to_uid;
    char scontext[SUPERCALL_SCONTEXT_LEN];
};

static long ver_and_cmd(long cmd)
{
    return (KP_VERSION << 32) | (0x1158L << 16) | (cmd & 0xFFFF);
}

int main(void)
{
    setvbuf(stdout, NULL, _IOLBF, 0);
    const char *key = "port-superkey-1158";

    long hello = syscall(76, key, ver_and_cmd(SUPERCALL_HELLO));
    printf("SU test: hello returned 0x%lx\n", hello);
    if (hello != SUPERCALL_HELLO_MAGIC) {
        printf("SU test: FAIL (supercall unavailable, errno=%d)\n", errno);
        reboot(RB_POWER_OFF);
        return 1;
    }

    struct su_profile profile = { .uid = 0, .to_uid = 1234, .scontext = "u:r:su:s0" };
    errno = 0;
    long rc = syscall(76, key, ver_and_cmd(SUPERCALL_SU), &profile);
    printf("SU test: SUPERCALL_SU returned 0x%lx errno=%d uid=%d euid=%d\n", rc, errno, getuid(), geteuid());
    if (rc == 0 && getuid() == 1234 && geteuid() == 1234) {
        printf("SU test: PASS (credential transition verified)\n");
    } else {
        printf("SU test: FAIL\n");
    }

    sync();
    reboot(RB_POWER_OFF);
    return 0;
}
