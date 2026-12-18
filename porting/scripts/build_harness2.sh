#!/usr/bin/env bash
set -u
cd /root/kfetch || exit 1
# Patch harness with kernel shims: fallthrough, IS_ENABLED, CONFIG_*
cat > harness/shims.h <<'EOF'
#ifndef SHIMS_H
#define SHIMS_H
#define fallthrough __attribute__((fallthrough))
#define IS_ENABLED(x) 0
#define CONFIG_HAVE_EFFICIENT_UNALIGNED_ACCESS 0
#endif
EOF
# insert shim include at top of harness.c
sed -i 's|#define STATIC static|#include "shims.h"\n#define STATIC static|' harness/harness.c
gcc -O1 -o harness/kerninflate harness/harness.c -I . -I zi -I harness 2>&1 | grep -v "warn_unused_result\|fread\|^ \|^$\|In file\|note:" | head -20
ls -la harness/kerninflate 2>/dev/null && echo BUILD_OK
