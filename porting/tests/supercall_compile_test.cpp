#include <cstdint>
#include <cstdio>
#include <type_traits>

#include "supercall.h"

#if defined(__i386__)
static_assert(std::is_same<decltype(ver_and_cmd("test", SUPERCALL_HELLO)), long>::value,
              "i386 supercall argument must use the native 32-bit long");
static_assert(sizeof(long) == 4, "i386 long must be 32-bit");
#else
static_assert(std::is_same<decltype(ver_and_cmd("test", SUPERCALL_HELLO)), int64_t>::value,
              "packed supercall argument must remain 64-bit on 64-bit ABIs");
#endif

int main()
{
#if defined(__i386__)
    const uint64_t expected = (uint64_t(0x1158) << 16) | SUPERCALL_HELLO;
#else
    const uint64_t expected = (uint64_t(0x0d09) << 32) | (uint64_t(0x1158) << 16) | SUPERCALL_HELLO;
#endif
    const uint64_t actual = static_cast<uint64_t>(ver_and_cmd("test", SUPERCALL_HELLO));
    std::printf("ver_and_cmd=0x%llx expected=0x%llx\n", static_cast<unsigned long long>(actual),
                static_cast<unsigned long long>(expected));
    return actual == expected ? 0 : 1;
}
