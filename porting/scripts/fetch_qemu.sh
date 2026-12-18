#!/usr/bin/env bash
set -u
cd /root/kfetch || exit 1
base="https://cdn.jsdelivr.net/gh/qemu/qemu@v10.2.0"
# The linux loader is in hw/i386/x86.c in newer qemu (load_linux). Fetch bigger files.
for f in hw/i386/x86.c hw/core/loader.c include/hw/i386/x86.h; do
  out="q_$(echo "$f" | tr / _)"
  curl -sL --max-time 40 -o "$out" "$base/$f"
  echo "$out $(stat -c%s "$out" 2>/dev/null)"
done
grep -n "payload\|gunzip\|gzip\|decompress\|init_size\|setup_sects" q_hw_i386_x86.c 2>/dev/null | head -40
