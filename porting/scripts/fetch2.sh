#!/usr/bin/env bash
set -u
cd /root/kfetch || exit 1
base="https://cdn.jsdelivr.net/gh/torvalds/linux@v6.18"
for f in arch/x86/boot/compressed/vmlinux.lds.S arch/x86/boot/compressed/Makefile arch/x86/boot/compressed/head_64.S arch/x86/boot/compressed/misc.c arch/x86/boot/header.S lib/decompress_inflate.c; do
  out="$(echo "$f" | tr / _)"
  curl -sL --max-time 30 -o "$out" "$base/$f"
  echo "$out $(stat -c%s "$out" 2>/dev/null)"
done
echo ==== lds ====
grep -n "init_size\|INIT_SIZE\|z_input_len\|z_output_len\|input_len\|input_data" arch_x86_boot_compressed_vmlinux.lds.S | head -30
echo ==== Makefile ====
grep -n "INIT_SIZE\|z_input_len\|piggy\|mkpiggy\|quiet_cmd_init_size" arch_x86_boot_compressed_Makefile | head -40
