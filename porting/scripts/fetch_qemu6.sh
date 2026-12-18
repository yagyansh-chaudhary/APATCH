#!/usr/bin/env bash
set -u
cd /root/kfetch || exit 1
# x86_load_linux must be defined in some file under hw/i386/. Try pc.c in v10.2.0 (61K) —
# grep for its definition there.
grep -n "void x86_load_linux" q_pc_10.c
# If not there, the function may be in hw/i386/pc.c older; but v9.2 pc.c had xen_load_linux only.
# In qemu 10, maybe it's in hw/i386/x86.c? we saw 463 lines only. Search via GitHub API?
curl -sL --max-time 30 "https://api.github.com/search/code?q=x86_load_linux+repo:qemu/qemu+in:file+language:c" 2>/dev/null | head -40
