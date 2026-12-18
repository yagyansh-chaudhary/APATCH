#!/usr/bin/env bash
# Round 26: K030 (0x1e00) boots, K031 (0x1f00) breaks. The breaking byte is in
# [0x20950d0+0x1e00, 0x20950d0+0x1f00) = blob offset [0x5e00, 0x5f00).
# Dump rtb_elf[0x2095ed0:0x2095fd0] and figure out what it is. Also bisect to the
# exact 0x100 block (K031 applies up to A+0x1f00; the breaking sub-block is the
# last 0x100). Build variants applying up to A+0x1e00+k for k in 0x100..0x1000.
# Actually K031 = [A, A+0x1f00). K030 = [A, A+0x1e00). So the breaking sub-block
# is [A+0x1e00, A+0x1f00). Bisect within that 0x100 with single-byte? First dump.
set -u
W=/root/qemu26work
mkdir -p "$W"
BT="/mnt/c/Users/user/Desktop/apatch/APATCH PORT/porting/build/boottest"
python3 -I - "$BT/wsl2-kernel.bzImage" "$BT/rtB-fit.bzImage" "$W" <<'PYEOF'
import struct, zlib, subprocess, os, sys, tempfile
stock_p, rtb_p, W = sys.argv[1], sys.argv[2], sys.argv[3]
s = bytearray(open(stock_p, "rb").read())
rtb = open(rtb_p, "rb").read()
ps = 0x42c4
pl = struct.unpack("<I", s[0x24c:0x250])[0]
do = zlib.decompressobj(47)
stock_elf = bytearray(do.decompress(bytes(s[ps:])))
do2 = zlib.decompressobj(47)
rtb_elf = do2.decompress(rtb[ps:])
A = 0x20950d0
print("rtb [A+0x1e00, A+0x1f00):", rtb_elf[A+0x1e00:A+0x1f00].hex())
print("stock same (zeros?):", set(stock_elf[A+0x1e00:A+0x1f00]))

base = bytearray(stock_elf)
phoff = struct.unpack("<Q", base[0x20:0x28])[0]
struct.pack_into("<Q", base, phoff + 32, 0x1ecb888)
struct.pack_into("<Q", base, phoff + 40, 0x1ecb888)
base[0x20910d0:0x20990d0] = rtb_elf[0x20910d0:0x20990d0]
# revert the breaking sub-block
base[A+0x1e00:A+0x1f00] = b"\0" * 0x100

def build(name, elf):
    tmp = tempfile.mkdtemp(); elfp = os.path.join(tmp, "v"); open(elfp, "wb").write(elf)
    co = zlib.compressobj(9, zlib.DEFLATED, 15 + 16, 8, zlib.Z_DEFAULT_STRATEGY)
    st = co.compress(bytes(elf)) + co.flush()
    tail = bytes(s[ps + pl:])
    v = bytearray(s[:ps]) + st
    if len(st) <= pl: v += b"\0" * (pl - len(st)) + tail
    else: v += tail
    struct.pack_into("<I", v, 0x24c, len(st))
    struct.pack_into("<I", v, 0x260, 0x2a4a000)
    open(f"{W}/{name}.bzImage", "wb").write(bytes(v))

build("T_revert1e00", bytes(base))
# also: apply chunk0+chunk1 but with the LAST 0x100 reverted -> should boot if that block is the culprit
PYEOF
run() {
  timeout 45 qemu-system-x86_64 -m 2048 -kernel "$2" \
    -append "console=ttyS0,115200 nokaslr loglevel=7" \
    -display none -serial "file:$W/$1.txt" -no-reboot >/dev/null 2>&1
  local c=$(stat -c%s "$W/$1.txt" 2>/dev/null || echo 0)
  echo "$1 console=$c $(grep -m1 -oE 'Linux version [^ ]+|uncompression error' "$W/$1.txt" 2>/dev/null)"
}
run T_revert1e00 "$W/T_revert1e00.bzImage"
