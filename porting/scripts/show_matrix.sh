#!/usr/bin/env bash
set -u
W=/root/qmx
for f in "$W"/*.txt; do
  n=$(basename "$f" .txt)
  c=$(stat -c%s "$f" 2>/dev/null || echo 0)
  first=$(grep -m1 -E "Linux version|uncompression error|System halted|KP x86" "$f" 2>/dev/null | head -c 80)
  echo "$n console=$c | $first"
done
