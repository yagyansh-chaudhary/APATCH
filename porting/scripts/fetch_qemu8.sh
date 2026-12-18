#!/usr/bin/env bash
set -u
cd /root/kfetch || exit 1
# jsdelivr flat listing failed (238 bytes = error). Download the qemu tarball partially?
# Better: use the gitiles-style raw from gitlab.com/qemu-project/qemu mirror.
for base in \
  "https://gitlab.com/qemu-project/qemu/-/raw/v10.2.0" \
  "https://cdn.jsdelivr.net/gh/qemu/qemu@v10.2.0"
do
  for f in hw/i386/x86.c; do
    code=$(curl -sL --max-time 30 -w "%{http_code}" -o q_x86_try.c "$base/$f")
    echo "$code $(stat -c%s q_x86_try.c) $base/$f"
  done
done
# Also try sourcegraph public API? Simpler: clone with filter (shallow) — qemu repo is ~400MB, too big.
# Use GitHub's raw via a different CDN:
curl -sL --max-time 60 -o q_x86_try2.c "https://raw.githubusercontent.com/qemu/qemu/v10.2.0/hw/i386/x86.c"
echo "raw.gh $(stat -c%s q_x86_try2.c)"
grep -n "x86_load_linux" q_x86_try2.c 2>/dev/null | head
