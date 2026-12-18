#!/bin/bash
B="/mnt/c/Users/user/Desktop/apatch/APATCH PORT/porting/build"
for t in kptools kptools-test kptools-asan kptools-linux-x86_64; do
  echo "== $t =="
  ls -la "$B/$t"
  "$B/$t" -p -i "$B/wsl-kernel.bzImage" -k "$B/kpimg-x86" -s testkey123 -o "/tmp/pt-$t.bzImage" 2>&1 | tail -6
  echo "EXIT=$?"
done
