#!/usr/bin/env bash
# Definitive: run the kernel-inflate harness on the ld10/ld12 streams of the
# patched elf, fed with avail_in = exact stream length.
set -u
cd /root/kfetch
for f in /root/qemu17work/ld9.gz /root/qemu17work/ld10.gz /root/qemu17work/ld12.gz; do
  sz=$(stat -c%s "$f")
  # harness expects a bzImage-like file with payload at offset; wrap: prepend 0x42c4 zero bytes
  python3 -I - "$f" "$f.wrapped" <<PYEOF
import sys
d = open(sys.argv[1], "rb").read()
open(sys.argv[2], "wb").write(b"\0" * 0x42c4 + d)
PYEOF
  echo "== $f (len $sz) =="
  ./harness/kerninflate "$f.wrapped" 42c4 "$(printf '%x' "$sz")"
done
