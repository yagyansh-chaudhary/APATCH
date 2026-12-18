#!/usr/bin/env bash
# Round 22: C000 (chunk [0x20910d0, 0x20950d0)) boots; C001 ([0x20950d0,0x20990d0))
# breaks. Bisect within chunk 1 at 256-byte granularity. The payload_flat_offset
# was 0x20910d0 (file) = flat 0x1e910d0? The kpimg blob starts at file 0x20910d0.
# Chunk 0 covers the first 16KB of the blob — boots. Chunk 1 (16KB..32KB of blob)
# breaks. The preset magic is at the blob TAIL (end of kpimg). kpimg size?
# Let's find where the KP magic is within the blob and what is at 0x20950d0.
set -u
W=/root/qemu22work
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

# find KP_MAGIC in rtb_elf
magic = b"KPIMG"  # guess; find actual: search for the preset magic used by code
# read from preset.h? just search common magics
for m in (b"KPIMG", b"APATCH", b"KPMAGIC", b"kpimg"):
    idx = rtb_elf.find(m)
    if idx >= 0:
        print("magic", m, "at elf", hex(idx))
# The blob region starts at 0x20910d0. What's at 0x20950d0 in rtb vs stock?
print("stock @0x20950d0:", bytes(stock_elf[0x20950d0:0x209510]).hex())
print("rtb   @0x20950d0:", bytes(rtb_elf[0x20950d0:0x209510]).hex())
# first diff in chunk1:
for i in range(0x20950d0, 0x20990d0):
    if stock_elf[i] != rtb_elf[i]:
        print("first diff in chunk1 at", hex(i), "stock", hex(stock_elf[i]), "rtb", hex(rtb_elf[i]))
        break

# bisect chunk1 in 256B sub-chunks
base = bytearray(stock_elf)
phoff = struct.unpack("<Q", base[0x20:0x28])[0]
struct.pack_into("<Q", base, phoff + 32, 0x1ecb888)
struct.pack_into("<Q", base, phoff + 40, 0x1ecb888)
# apply chunk0 (boots)
base[0x20910d0:0x20950d0] = rtb_elf[0x20910d0:0x20950d0]

A, B = 0x20950d0, 0x20990d0
SUB = 0x100
subs = [(a, min(a + SUB, B)) for a in range(A, B, SUB)]
print(f"chunk1 in {len(subs)} sub-chunks")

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

cur = bytearray(base)
for i, (a, b) in enumerate(subs):
    cur[a:b] = rtb_elf[a:b]
    build(f"S{i:03d}", bytes(cur))
print("built", len(subs))
PYEOF
run() {
  timeout 45 qemu-system-x86_64 -m 2048 -kernel "$2" \
    -append "console=ttyS0,115200 nokaslr loglevel=7" \
    -display none -serial "file:$W/$1.txt" -no-reboot >/dev/null 2>&1
  local c=$(stat -c%s "$W/$1.txt" 2>/dev/null || echo 0)
  echo "$1 console=$c $(grep -m1 -oE 'Linux version [^ ]+' "$W/$1.txt" 2>/dev/null)"
}
# binary search: test S000, S032, S064, S096, S128, S160, S192, S224, S255
for i in 000 032 064 096 128 160 192 224 255; do
  f="$W/S${i}.bzImage"
  [ -f "$f" ] && run "S${i}" "$f"
done
