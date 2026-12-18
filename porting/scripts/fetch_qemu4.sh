#!/usr/bin/env bash
set -u
cd /root/kfetch || exit 1
# x86_load_linux is defined somewhere; grep the declaration in x86.h, then find the file.
grep -rn "x86_load_linux" q_include_hw_i386_x86.h q_hw_i386_x86.c 2>/dev/null | head
# It may live in hw/i386/pc.c in v10? grep pc.c body
curl -sL --max-time 40 -o q_x86_full.c "https://cdn.jsdelivr.net/gh/qemu/qemu@v10.2.0/hw/i386/x86.c"
grep -n "x86_load_linux\|void x86_load" q_x86_full.c | head
# Maybe the loader moved to hw/i386/linux_x86.c? Try a few names
for name in linux_x86.c x86-linux.c loader.c fw_cfg.c; do
  code=$(curl -sL --max-time 20 -w "%{http_code}" -o "q_try_$name" "https://cdn.jsdelivr.net/gh/qemu/qemu@v10.2.0/hw/i386/$name")
  echo "$code $(stat -c%s q_try_$name 2>/dev/null) $name"
done
