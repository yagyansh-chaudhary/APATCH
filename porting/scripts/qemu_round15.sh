#!/usr/bin/env bash
# Round 15: rerun V0..V3 with serial to a known-good capture and check; previous run
# wrote 0-byte consoles for ALL including V0_stock — suspicious: maybe the -serial
# file path or the grown file size broke the loader? V0 file is 15317892 (0xe9c464?)
# Actually V0_stock file = ps + gz + pad + 4. gz for stock elf via gzip -9 -n should
# equal stock stream 0xe978ae -> file = 0x42c4+0xe978ae = 0xe9bb72 -> +pad+4 = 0xe9bb80.
# But ls shows 15317892 = 0xE9C464. That is BIGGER — because gzip -9 -n of the
# decompressed elf was NOT byte-identical here? Earlier gzip_test said identical...
# Earlier test used the same stock file and got identical. Here V0 gz=0xe978ae printed
# "built V0_stock: elf=0x29ae788 gz=0xe978ae" — so gz == pl. Then file should be
# 0x42c4 + 0xe978ae + pad + 4 ≈ 0xe9bb80 = 15299456. But ls shows 15317892.
# 15317892 - 15299456 = 18436. Something appended more. OH: v = bytearray(s[:ps]) + gz
# — s[:ps] is 0x42c4 bytes, gz 0xe978ae -> 0xe9bb72, then pad to 16 -> 0xe9bb80,
# +4 -> 0xe9bb84 = 15299460. Still not 15317892. Hmm, 15317892 = 0xE9C464.
# Whatever — maybe run() failed because qemu errored on the file? rc wasn't printed
# due to the huge-output truncation. Rerun cleanly.
set -u
W=/root/qemu14work
run() {
  timeout 90 qemu-system-x86_64 -m 2048 -kernel "$2" \
    -append "console=ttyS0,115200 nokaslr loglevel=7" \
    -display none -serial "file:$W/$1.txt" -no-reboot >"$W/$1.err" 2>&1
  echo "$1 rc=$? console=$(stat -c%s "$W/$1.txt" 2>/dev/null) err=$(head -c 200 "$W/$1.err" 2>/dev/null)"
  grep -m3 -E "Linux version|KP x86|uncompression|System halted" "$W/$1.txt" 2>/dev/null
}
for v in V0_stock V1_phdrbump V2_blobonly V3_full; do
  [ -f "$W/$v.bzImage" ] && run "$v" "$W/$v.bzImage"
done
