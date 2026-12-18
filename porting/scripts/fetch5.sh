#!/usr/bin/env bash
set -u
cd /root/kfetch || exit 1
# build.c lives in arch/x86/boot/tools/ in older trees; in newer trees it may have moved.
# Try several paths/tags.
for spec in \
  "v6.6|arch/x86/boot/tools/build.c" \
  "v6.1|arch/x86/boot/tools/build.c" \
  "v6.18|arch/x86/tools/build.c" \
  "v6.18|arch/x86/boot/tools/build.c" \
  "v5.15|arch/x86/boot/tools/build.c" \
  "master|arch/x86/boot/tools/build.c"
do
  tag="${spec%%|*}"; path="${spec#*|}"
  url="https://cdn.jsdelivr.net/gh/torvalds/linux@${tag}/${path}"
  code=$(curl -sL --max-time 30 -w "%{http_code}" -o build_try.c "$url")
  sz=$(stat -c%s build_try.c 2>/dev/null || echo 0)
  echo "$code $sz $url"
  if [ "$code" = "200" ] && [ "$sz" -gt 8000 ]; then cp build_try.c build.c; echo "GOT from $url"; break; fi
done
if [ -f build.c ] && [ "$(stat -c%s build.c)" -gt 8000 ]; then
  grep -n "init_size\|payload_offset\|payload_length\|crc\|INIT_SIZE\|setup_header" build.c | head -40
fi
