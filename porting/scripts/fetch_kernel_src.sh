#!/usr/bin/env bash
# Fetch linux v6.18 arch/x86 boot sources for reference (read-only research).
set -u
cd /root/kfetch || exit 1
for base in \
  "https://cdn.jsdelivr.net/gh/torvalds/linux@v6.18" \
  "https://fastly.jsdelivr.net/gh/torvalds/linux@v6.18" \
  "https://raw.gitmirror.com/torvalds/linux/v6.18" \
  "https://ghproxy.net/https://raw.githubusercontent.com/torvalds/linux/v6.18" \
  "https://raw.githubusercontent.com/torvalds/linux/v6.18"
do
  for f in arch/x86/boot/tools/build.c arch/x86/boot/compressed/head_64.S arch/x86/boot/compressed/misc.c arch/x86/boot/header.S; do
    out="$(basename "$f")"
    code=$(curl -sL --max-time 25 -w "%{http_code}" -o "$out" "$base/$f" 2>/dev/null || echo 000)
    sz=$(stat -c%s "$out" 2>/dev/null || echo 0)
    echo "$code $sz $base/$f"
  done
  if [ -s build.c ] && [ "$(stat -c%s build.c)" -gt 10000 ]; then echo GOT_BUILD; break; fi
done
ls -la
