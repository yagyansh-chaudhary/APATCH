#!/usr/bin/env bash
# Round 27: reverting [A+0x1e00,A+0x1f00) did NOT fix boot (T_revert1e00 still 0).
# So the culprit is NOT solely that sub-block; the failure is cumulative/stateful —
# e.g. the decompressor's parse_elf/handle_relocations reads the phdr filesz and
# copies that many bytes; content beyond a certain point doesn't matter for boot
# UNLESS the kernel's early code reads it. But we see boot FAIL (no console) with
# blob chunks 0..K030 applied, and SUCCESS with 0..K028. Hmm K029/K030 booted!
# K031 broke. T_revert1e00 (K031 with last 0x100 zeroed) still broke => the breaking
# bytes are in [A+0x1e00, A+0x1f00) but zeroing them didn't help?? That means the
# breakage isn't about those bytes' content but about the STREAM/geometry? No —
# stream is recompressed each time; plen accurate; tail verbatim.
#
# Wait: maybe the issue is that zeroing [A+0x1e00,A+0x1f00) in the STOCK base leaves
# the rtb bytes in [A, A+0x1e00) applied, and K030 (up to A+0x1e00) BOOTED. So
# T_revert1e00 == K030 + zeros == should equal K030 effectively. But it broke!
# Unless my base construction differs: in round23, K variants had base0 = phdr bump +
# chunk0 only, then applied [A, A+k). In round26, base = phdr bump + chunk0+chunk1
# (full 0x20910d0..0x20990d0), then reverted last 0x100. Those should be identical
# to K030... unless the revert range is wrong: A+0x1e00..A+0x1f00 zeroed, leaving
# [A, A+0x1e00) applied — same as K030. But result differs (boot vs no boot)?!
# Possibly flaky qemu timing? Or I made an error. Let's re-run K030 and
# T_revert1e00 side by side, plus rebuild K030 fresh.
set -u
W=/root/qemu27work
mkdir -p "$W"
BT="/mnt/c/Users/user/Desktop/apatch/APATCH PORT/porting/build/boottest"
# copy existing artifacts
cp /root/qemu23work/K030.bzImage "$W/" 2>/dev/null
cp /root/qemu26work/T_revert1e00.bzImage "$W/" 2>/dev/null
run() {
  timeout 60 qemu-system-x86_64 -m 2048 -kernel "$2" \
    -append "console=ttyS0,115200 nokaslr loglevel=7" \
    -display none -serial "file:$W/$1.txt" -no-reboot >/dev/null 2>&1
  local c=$(stat -c%s "$W/$1.txt" 2>/dev/null || echo 0)
  echo "$1 console=$c $(grep -m1 -oE 'Linux version [^ ]+|uncompression error' "$W/$1.txt" 2>/dev/null)"
}
run K030_again "$W/K030.bzImage"
run T_revert_again "$W/T_revert1e00.bzImage"
# byte-compare the two ELFs inside
python3 -I - "$W/K030.bzImage" "$W/T_revert1e00.bzImage" <<'PYEOF'
import struct, zlib, sys
a = open(sys.argv[1], "rb").read(); b = open(sys.argv[2], "rb").read()
ps = 0x42c4
def elf(d):
    do = zlib.decompressobj(47)
    return do.decompress(d[ps:])
ea, eb = elf(a), elf(b)
print("elf lens", hex(len(ea)), hex(len(eb)))
diffs = [i for i in range(min(len(ea), len(eb))) if ea[i] != eb[i]]
print("num diff bytes:", len(diffs), "first:", [hex(x) for x in diffs[:10]], "last:", [hex(x) for x in diffs[-5:]] if diffs else None)
print("file lens", hex(len(a)), hex(len(b)))
fd = [i for i in range(min(len(a), len(b))) if a[i] != b[i]]
print("file diff bytes:", len(fd), [hex(x) for x in fd[:10]])
PYEOF
