#!/usr/bin/env bash
set -u
cd /root/kfetch || exit 1
ls -la q_x86_try.c q_x86_try2.c 2>/dev/null
grep -c "" q_x86_try.c 2>/dev/null
grep -n "load_linux" q_x86_try.c 2>/dev/null | head
# Download via gitlab raw (which worked) the x86.c and grep:
curl -sL --max-time 30 -o q_x86_gl.c "https://gitlab.com/qemu-project/qemu/-/raw/v10.2.0/hw/i386/x86.c"
grep -n "load_linux\|gunzip" q_x86_gl.c | head
wc -l q_x86_gl.c
