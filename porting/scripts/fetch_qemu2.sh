#!/usr/bin/env bash
set -u
cd /root/kfetch || exit 1
# x86.c is small because load_linux moved; search qemu repo layout via jsdelivr dir listing is not possible.
# Try known paths across versions:
for path in \
  "v10.2.0|hw/i386/x86.c" \
  "v10.2.0|hw/i386/linux.c" \
  "v9.2.0|hw/i386/pc.c" \
  "v8.2.0|hw/i386/pc.c" \
  "master|hw/i386/x86.c"
do
  tag="${path%%|*}"; f="${path#*|}"
  out="q_$(echo "$f" | tr / _)_${tag}"
  code=$(curl -sL --max-time 40 -w "%{http_code}" -o "$out" "https://cdn.jsdelivr.net/gh/qemu/qemu@${tag}/${f}")
  sz=$(stat -c%s "$out" 2>/dev/null || echo 0)
  echo "$code $sz $tag/$f"
  if [ "$code" = "200" ] && [ "$sz" -gt 40000 ]; then
    grep -n "payload_length\|payload_offset\|gunzip\|load_linux\|init_size" "$out" | head -20
  fi
done
