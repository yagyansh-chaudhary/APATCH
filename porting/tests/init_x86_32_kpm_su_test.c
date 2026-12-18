/* Freestanding i386 Linux /init for APatch stock and patched QEMU boots.
 *
 * The same image is a negative control on a stock kernel and a positive
 * HELLO/SU/KPM test on a patched kernel.  There is no libc, interpreter, or
 * host runtime dependency.  i386 supercalls carry only the low 32 bits of
 * ver_and_cmd: (0x1158 << 16) | (cmd & 0xffff).
 */

#if !defined(__i386__)
#error "This test must be compiled for 32-bit i386"
#endif

typedef unsigned int u32;
typedef signed int s32;

typedef char u32_must_be_32_bits[(sizeof(u32) == 4) ? 1 : -1];
typedef char pointers_must_be_32_bits[(sizeof(void *) == 4) ? 1 : -1];

/* Mainline arch/x86/entry/syscalls/syscall_32.tbl numbers. */
#define SYS_EXIT 1
#define SYS_WRITE 4
#define SYS_GETUID 24
#define SYS_GETEUID 49
#define SYS_REBOOT 88
#define SYS_TRUNCATE_SUPERCALL 92

#define SUPERCALL_HELLO 0x1000U
#define SUPERCALL_SU 0x1010U
#define SUPERCALL_KPM_LOAD 0x1020U
#define SUPERCALL_KPM_NUMS 0x1030U
#define SUPERCALL_HELLO_MAGIC ((s32)0x11581158U)
#define SUPERCALL_TAG 0x1158U

#define REBOOT_MAGIC1 0xfee1deadU
#define REBOOT_MAGIC2 0x28121969U
#define REBOOT_POWER_OFF 0x4321fedcU

struct su_profile {
    s32 uid;
    s32 to_uid;
    char scontext[0x60];
};

/* int 0x80: eax=nr, ebx/ecx/edx/esi/edi/ebp=args 1..6, eax=result.
 * Errors are returned directly as negative errno values, without libc's
 * errno translation.  The build uses -fomit-frame-pointer so ebp is available.
 */
static inline s32 syscall6(u32 nr, u32 a1, u32 a2, u32 a3, u32 a4, u32 a5, u32 a6)
{
    register u32 rbp __asm__("ebp") = a6;
    s32 result;
    __asm__ volatile("int $0x80"
                     : "=a"(result)
                     : "0"(nr), "b"(a1), "c"(a2), "d"(a3), "S"(a4), "D"(a5), "r"(rbp)
                     : "memory", "cc");
    return result;
}

static u32 string_length(const char *text)
{
    u32 length = 0;
    while (text[length]) length++;
    return length;
}

static void print(const char *text)
{
    (void)syscall6(SYS_WRITE, 1, (u32)text, string_length(text), 0, 0, 0);
}

static void print_hex(u32 value)
{
    static const char digits[] = "0123456789abcdef";
    char output[11];
    output[0] = '0';
    output[1] = 'x';
    for (u32 i = 0; i < 8; i++) output[2 + i] = digits[(value >> ((7 - i) * 4)) & 0xfU];
    output[10] = 0;
    print(output);
}

static void print_unsigned(u32 value)
{
    char output[11];
    u32 position = 10;
    output[position] = 0;
    do {
        output[--position] = (char)('0' + value % 10U);
        value /= 10U;
    } while (value);
    print(output + position);
}

static void print_signed(s32 value)
{
    if (value < 0) {
        print("-");
        print_unsigned(0U - (u32)value);
    } else {
        print_unsigned((u32)value);
    }
}

static s32 supercall(u32 command, u32 arg1, u32 arg2, u32 arg3)
{
    static const char key[] = "port-superkey-1158";
    const u32 packed = (SUPERCALL_TAG << 16) | (command & 0xffffU);
    return syscall6(SYS_TRUNCATE_SUPERCALL, (u32)key, packed, arg1, arg2, arg3, 0);
}

static __attribute__((noreturn)) void power_off(s32 test_status)
{
    print("I386_KPTEST: POWEROFF status=");
    print_signed(test_status);
    print("\n");

    const s32 result = syscall6(SYS_REBOOT, REBOOT_MAGIC1, REBOOT_MAGIC2, REBOOT_POWER_OFF, 0, 0, 0);
    print("I386_KPTEST: POWEROFF syscall failed raw=");
    print_hex((u32)result);
    print("\n");

    /* Do not execute a privileged hlt in userspace or wait for the outer
     * timeout.  Exiting PID 1 gives an immediate kernel panic; the QEMU
     * runner's panic=1/-no-reboot options then terminate the failed case.
     */
    for (;;) (void)syscall6(SYS_EXIT, (u32)test_status, 0, 0, 0, 0, 0);
}

static __attribute__((noreturn)) void run_tests(void)
{
    s32 failures = 0;

    print("I386_KPTEST: BEGIN arch=i386 supercall_nr=92 key=port-superkey-1158\n");
    const s32 hello = supercall(SUPERCALL_HELLO, 0, 0, 0);
    print("I386_KPTEST: HELLO raw=");
    print_hex((u32)hello);
    print(" signed=");
    print_signed(hello);
    print("\n");

    if (hello < 0) {
        /* Stock syscall 92 is truncate.  The superkey is not a real path, so
         * the unpatched syscall must fail rather than return the KP magic.
         */
        print("I386_KPTEST: STOCK_NEGATIVE_HELLO_OK\n");
        print("I386_KPTEST: STOCK_TEST_DONE\n");
        power_off(0);
    }
    if (hello != SUPERCALL_HELLO_MAGIC) {
        print("I386_KPTEST: PATCHED_HELLO_MAGIC_FAIL expected=0x11581158\n");
        print("I386_KPTEST: PATCHED_TEST_DONE_FAIL\n");
        power_off(1);
    }
    print("I386_KPTEST: PATCHED_HELLO_MAGIC_OK\n");

    struct su_profile profile;
    profile.uid = 0;
    profile.to_uid = 1234;
    for (u32 i = 0; i < sizeof(profile.scontext); i++) profile.scontext[i] = 0;
    static const char context[] = "u:r:su:s0";
    for (u32 i = 0; i < sizeof(context); i++) profile.scontext[i] = context[i];

    const s32 su = supercall(SUPERCALL_SU, (u32)&profile, 0, 0);
    const s32 uid = syscall6(SYS_GETUID, 0, 0, 0, 0, 0, 0);
    const s32 euid = syscall6(SYS_GETEUID, 0, 0, 0, 0, 0, 0);
    print("I386_KPTEST: SU raw=");
    print_hex((u32)su);
    print(" uid=");
    print_signed(uid);
    print(" euid=");
    print_signed(euid);
    print("\n");
    if (su == 0 && uid == 1234 && euid == 1234) {
        print("I386_KPTEST: SU_UID_EUID_1234_OK\n");
    } else {
        print("I386_KPTEST: SU_UID_EUID_1234_FAIL\n");
        failures = 1;
    }

    static const char module_path[] = "/hello.x86_32.kpm";
    static const char module_args[] = "qemu-ok";
    print("I386_KPTEST: KPM_LOAD path=/hello.x86_32.kpm args=qemu-ok\n");
    const s32 count_before = supercall(SUPERCALL_KPM_NUMS, 0, 0, 0);
    const s32 loaded = supercall(SUPERCALL_KPM_LOAD, (u32)module_path, (u32)module_args, 0);
    const s32 count_after = supercall(SUPERCALL_KPM_NUMS, 0, 0, 0);
    print("I386_KPTEST: KPM count_before=");
    print_signed(count_before);
    print(" load_raw=");
    print_hex((u32)loaded);
    print(" count_after=");
    print_signed(count_after);
    print("\n");
    if (count_before == 0 && loaded == 0 && count_after == 1) {
        print("I386_KPTEST: RUNTIME_KPM_LOAD_COUNT_OK\n");
    } else {
        print("I386_KPTEST: RUNTIME_KPM_LOAD_COUNT_FAIL\n");
        failures = 1;
    }

    if (failures) {
        print("I386_KPTEST: PATCHED_TEST_DONE_FAIL\n");
        power_off(1);
    }
    print("I386_KPTEST: PATCHED_TEST_DONE_PASS\n");
    power_off(0);
}

__attribute__((noreturn)) void _start(void)
{
    run_tests();
}
