#!/bin/bash
# Toolchain / environment check for the APatch x86/x86_64 port (runs inside WSL Ubuntu)
echo "=== kernel/arch ==="
uname -m
lsb_release -ds 2>/dev/null
echo "=== compilers ==="
echo "GCC:   $(gcc --version 2>/dev/null | head -1 || echo MISSING)"
echo "MAKE:  $(make --version 2>/dev/null | head -1 || echo MISSING)"
echo "CLANG: $(clang --version 2>/dev/null | head -1 || echo MISSING)"
echo "CMAKE: $(cmake --version 2>/dev/null | head -1 || echo MISSING)"
echo "LD:    $(ld --version 2>/dev/null | head -1 || echo MISSING)"
echo "OBJCOPY: $(objcopy --version 2>/dev/null | head -1 || echo MISSING)"
echo "=== cross arm64 ==="
echo "AARCH64-GCC: $(aarch64-linux-gnu-gcc --version 2>/dev/null | head -1 || echo MISSING)"
echo "=== other tools ==="
echo "GIT:  $(git --version 2>/dev/null || echo MISSING)"
echo "CURL: $(curl --version 2>/dev/null | head -1 || echo MISSING)"
echo "7Z:   $(7z 2>/dev/null | head -1 || echo MISSING)"
echo "=== network ==="
echo "github http code: $(curl -s -o /dev/null -w '%{http_code}' --max-time 10 https://github.com 2>/dev/null || echo FAIL)"
echo "=== disk (WSL fs) ==="
df -h / | tail -1 | awk '{print "free:", $4}'
echo "=== repos visible from WSL ==="
ls "/mnt/c/Users/user/Desktop/APATCH PORT/" 2>/dev/null
