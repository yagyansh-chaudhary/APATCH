#!/usr/bin/env bash
# Round 23: S000 (first 256B of chunk1 applied) boots; S032 (first 8KB) breaks.
# Bisect [0x20950d0, 0x20950d0+0x2000) in 256B steps -> test S001..S007.
# Also dump what is at 0x20950d0..0x20952d0 in rtb_elf (bytes) to understand.
set -u
W=/root/qemu23work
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
print("rtb bytes @0x20950d0..+0x40:", bytes(rtb_elf[0x20950d0:0x2095110]).hex())
# disassemble around 0x20950d0? It's data in the gap (stock zeros). The blob is
# kpimg code. file 0x20950d0 = ph0 off 0x200000 + 0x950d0 -> flat 0x1e910d0+0x4000?
# payload_flat_offset = 0x20910d0 (file). flat = file - 0x200000 + (pa - phys_base)?
# pa=0x1000000 at off 0x200000, so flat = file - 0x200000 + 0x0? phys_base=0x1000000,
# flat = pa - phys_base = (0x1000000 + (file-0x200000)) - 0x1000000 = file - 0x200000.
# So file 0x20950d0 = flat 0x1e950d0 = payload_flat_offset(0x1e910d0) + 0x4000.
# So chunk1 = blob offset 0x4000..0x8000.

base = bytearray(stock_elf)
phoff = struct.unpack("<Q", base[0x20:0x28])[0]
struct.pack_into("<Q", base, phoff + 32, 0x1ecb888)
struct.pack_into("<Q", base, phoff + 40, 0x1ecb888)
base[0x20910d0:0x20990d0] = rtb_elf[0x20910d0:0x20990d0]  # chunks 0+1
# revert chunk1 sub-parts progressively: test applying only sub [0x20950d0, 0x20950d0+k)
A = 0x20950d0
SUB = 0x100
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

# variants: apply blob chunk0 + chunk1 sub-range [A, A+k) for k in 0x100..0x4000 step 0x100
base0 = bytearray(stock_elf)
struct.pack_into("<Q", base0, phoff + 32, 0x1ecb888)
struct.pack_into("<Q", base0, phoff + 40, 0x1ecb888)
base0[0x20910d0:0x20950d0] = rtb_elf[0x20910d0:0x20950d0]  # chunk0 only (boots)
for k in range(0x100, 0x4001, 0x100):
    v = bytearray(base0)
    v[A:A + k] = rtb_elf[A:A + k]
    build(f"K{k//0x100:03d}", bytes(v))
print("built K variants")
PYEOF
run() {
  timeout 45 qemu-system-x86_64 -m 2048 -kernel "$2" \
    -append "console=ttyS0,115200 nokaslr loglevel=7" \
    -display none -serial "file:$W/$1.txt" -no-reboot >/dev/null 2>&1
  local c=$(stat -c%s "$W/$1.txt" 2>/dev/null || echo 0)
  echo "$1 console=$c $(grep -m1 -oE 'Linux version [^ ]+' "$W/$1.txt" 2>/dev/null)"
}
for i in 001 002 004 008 016 032 048 064; do
  f="$W/K${i}.bzImage"
  [ -f "$f" ] && run "K${i}" "$f"
done
