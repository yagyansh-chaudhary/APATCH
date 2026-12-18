/* Freestanding x86_64 Linux /init for APatch QEMU verification.
 * No libc, dynamic loader, or host runtime is required. */

typedef unsigned long u64;
typedef long s64;

#define SYS_WRITE 1
#define SYS_GETUID 102
#define SYS_GETEUID 107
#define SYS_REBOOT 169
#define NR_SUPERCALL 76

#define SUPERCALL_HELLO 0x1000
#define SUPERCALL_SU 0x1010
#define SUPERCALL_KPM_LOAD 0x1020
#define SUPERCALL_KPM_UNLOAD 0x1021
#define SUPERCALL_KPM_CONTROL 0x1022
#define SUPERCALL_KPM_NUMS 0x1030
#define SUPERCALL_KPM_LIST 0x1031
#define SUPERCALL_KPM_INFO 0x1032
#define SUPERCALL_HELLO_MAGIC 0x11581158L
#define KP_VERSION 0x0d09L
#define REBOOT_MAGIC1 0xfee1deadL
#define REBOOT_MAGIC2 0x28121969L
#define REBOOT_POWER_OFF 0x4321fedcL

struct su_profile {
    int uid;
    int to_uid;
    char scontext[0x60];
};

static inline s64 syscall6(s64 nr, s64 a1, s64 a2, s64 a3, s64 a4, s64 a5, s64 a6)
{
    register s64 r10 __asm__("r10") = a4;
    register s64 r8 __asm__("r8") = a5;
    register s64 r9 __asm__("r9") = a6;
    s64 result;
    __asm__ volatile("syscall"
                     : "=a"(result)
                     : "a"(nr), "D"(a1), "S"(a2), "d"(a3), "r"(r10), "r"(r8), "r"(r9)
                     : "rcx", "r11", "memory");
    return result;
}

void *memset(void *dest, int value, u64 count)
{
    unsigned char *out = dest;
    for (u64 i = 0; i < count; i++) out[i] = (unsigned char)value;
    return dest;
}

void *memcpy(void *dest, const void *source, u64 count)
{
    unsigned char *out = dest;
    const unsigned char *in = source;
    for (u64 i = 0; i < count; i++) out[i] = in[i];
    return dest;
}

static u64 string_length(const char *text)
{
    u64 length = 0;
    while (text[length]) length++;
    return length;
}

static int contains_text(const char *text, const char *needle)
{
    u64 text_len = string_length(text);
    u64 needle_len = string_length(needle);
    if (!needle_len || needle_len > text_len) return 0;
    for (u64 i = 0; i + needle_len <= text_len; i++) {
        u64 j = 0;
        while (j < needle_len && text[i + j] == needle[j]) j++;
        if (j == needle_len) return 1;
    }
    return 0;
}

static void print(const char *text)
{
    syscall6(SYS_WRITE, 1, (s64)text, string_length(text), 0, 0, 0);
}

static void print_hex(u64 value)
{
    char output[19];
    const char digits[] = "0123456789abcdef";
    output[0] = '0';
    output[1] = 'x';
    for (int i = 0; i < 16; i++) output[2 + i] = digits[(value >> ((15 - i) * 4)) & 15];
    output[18] = 0;
    print(output);
}

static void print_decimal(u64 value)
{
    char output[21];
    int position = 20;
    output[position--] = 0;
    do {
        output[position--] = (char)('0' + value % 10);
        value /= 10;
    } while (value);
    print(output + position + 1);
}

static s64 supercall(s64 command, s64 arg1, s64 arg2, s64 arg3)
{
    static const char key[] = "port-superkey-1158";
    s64 packed = (KP_VERSION << 32) | (0x1158L << 16) | command;
    return syscall6(NR_SUPERCALL, (s64)key, packed, arg1, arg2, arg3, 0);
}

static s64 supercall4(s64 command, s64 arg1, s64 arg2, s64 arg3, s64 arg4)
{
    static const char key[] = "port-superkey-1158";
    s64 packed = (KP_VERSION << 32) | (0x1158L << 16) | command;
    return syscall6(NR_SUPERCALL, (s64)key, packed, arg1, arg2, arg3, arg4);
}

static __attribute__((noreturn)) void power_off(void)
{
    print("KPTEST: powering off\n");
    syscall6(SYS_REBOOT, REBOOT_MAGIC1, REBOOT_MAGIC2, REBOOT_POWER_OFF, 0, 0, 0);
    for (;;) __asm__ volatile("hlt");
}

static __attribute__((noreturn)) void run_tests(void)
{
    print("KPTEST: begin\n");
    s64 hello = supercall(SUPERCALL_HELLO, 0, 0, 0);
    print("KPTEST: hello=");
    print_hex((u64)hello);
    print("\n");
    if (hello != SUPERCALL_HELLO_MAGIC) {
        print("KPTEST: HELLO FAIL\n");
        power_off();
    }
    print("KPTEST: HELLO OK\n");

    struct su_profile profile;
    profile.uid = 0;
    profile.to_uid = 1234;
    const char context[] = "u:r:su:s0";
    for (u64 i = 0; i < sizeof(profile.scontext); i++) profile.scontext[i] = 0;
    for (u64 i = 0; i < sizeof(context); i++) profile.scontext[i] = context[i];

    s64 su = supercall(SUPERCALL_SU, (s64)&profile, 0, 0);
    s64 uid = syscall6(SYS_GETUID, 0, 0, 0, 0, 0, 0);
    s64 euid = syscall6(SYS_GETEUID, 0, 0, 0, 0, 0, 0);
    print("KPTEST: su=");
    print_hex((u64)su);
    print(" uid=");
    print_decimal((u64)uid);
    print(" euid=");
    print_decimal((u64)euid);
    print("\n");
    print(su == 0 && uid == 1234 && euid == 1234 ? "KPTEST: SU OK\n" : "KPTEST: SU FAIL\n");

    static const char module_path[] = "/hello.kpm";
    static const char module_args[] = "qemu-ok";
    s64 loaded = 0;
    s64 count = supercall(SUPERCALL_KPM_NUMS, 0, 0, 0);
    if (count == 0) {
        loaded = supercall(SUPERCALL_KPM_LOAD, (s64)module_path, (s64)module_args, 0);
        count = supercall(SUPERCALL_KPM_NUMS, 0, 0, 0);
    }
    print("KPTEST: kpm_load=");
    print_hex((u64)loaded);
    print(" kpm_count=");
    print_decimal((u64)count);
    print("\n");
    print(loaded == 0 && count >= 1 ? "KPTEST: KPM LOAD OK\n" : "KPTEST: KPM LOAD FAIL\n");
    if (loaded != 0 || count < 1) power_off();

    static const char module_name[] = "kpm-hello-demo";
    static char control_out[64];
    static char list_out[256];
    static char info_out[1024];
    memset(control_out, 0, sizeof(control_out));
    memset(list_out, 0, sizeof(list_out));
    memset(info_out, 0, sizeof(info_out));

    s64 controlled = supercall4(SUPERCALL_KPM_CONTROL, (s64)module_name, (s64)module_args,
                                (s64)control_out, sizeof(control_out));
    if (controlled == 0 && contains_text(control_out, "echo: qemu-ok")) {
        print("KPTEST: KPM CONTROL OK\n");
    } else {
        print("KPTEST: KPM CONTROL FAIL\n");
        power_off();
    }

    s64 listed = supercall(SUPERCALL_KPM_LIST, (s64)list_out, sizeof(list_out), 0);
    s64 informed = supercall(SUPERCALL_KPM_INFO, (s64)module_name, (s64)info_out, sizeof(info_out));
    if (listed > 0 && informed > 0 && contains_text(list_out, module_name) &&
        contains_text(info_out, module_name)) {
        print("KPTEST: KPM LIST INFO OK\n");
    } else {
        print("KPTEST: KPM LIST INFO FAIL\n");
        power_off();
    }

    static const char missing_name[] = "kpm-does-not-exist";
    s64 missing = supercall(SUPERCALL_KPM_INFO, (s64)missing_name, (s64)info_out, sizeof(info_out));
    if (missing == -2) {
        print("KPTEST: KPM MISSING INFO OK\n");
    } else {
        print("KPTEST: KPM MISSING INFO FAIL\n");
        power_off();
    }

    s64 unloaded = supercall(SUPERCALL_KPM_UNLOAD, (s64)module_name, 0, 0);
    count = supercall(SUPERCALL_KPM_NUMS, 0, 0, 0);
    if (unloaded != 0 || count != 0) {
        print("KPTEST: KPM UNLOAD FAIL\n");
        power_off();
    }
    loaded = supercall(SUPERCALL_KPM_LOAD, (s64)module_path, (s64)module_args, 0);
    count = supercall(SUPERCALL_KPM_NUMS, 0, 0, 0);
    if (loaded == 0 && count == 1) {
        print("KPTEST: KPM UNLOAD RELOAD OK\n");
    } else {
        print("KPTEST: KPM RELOAD FAIL\n");
        power_off();
    }
    print("KPTEST: DONE\n");
    power_off();
}

__attribute__((noreturn)) void _start(void)
{
    run_tests();
}
