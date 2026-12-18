#!/usr/bin/env bash
# Round 19: p_* all fail. Bisect the patched ELF: apply diff regions one at a time
# to the STOCK elf, recompress with zlib9 (boot-proven), grow file if needed (plen
# accurate, tail zeroed after stream? NO — keep tail verbatim by making file big
# enough: file = ps + max(pl, stream) + tail). Boot each.
# Diffs: phdr bump (0x60,0x68), blob region (~0x20910d0..0x20cb887), hook (~0x24afb05).
set -u
W=/root/qemu19work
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

# coarse diff regions (merge gaps < 64)
regions = []
in_r = False; start = 0
for i in range(min(len(stock_elf), len(rtb_elf))):
    if stock_elf[i] != rtb_elf[i]:
        if not in_r: in_r = True; start = i
    else:
        if in_r:
            in_r = False
            if regions and start - regions[-1][1] < 64:
                regions[-1] = (regions[-1][0], i)
            else:
                regions.append((start, i))
if in_r: regions.append((start, len(stock_elf)))
print("coarse regions:", [(hex(a), hex(b), hex(b - a)) for a, b in regions])

def build(name, elf):
    tmp = tempfile.mkdtemp(); elfp = os.path.join(tmp, "v"); open(elfp, "wb").write(elf)
    co = zlib.compressobj(9, zlib.DEFLATED, 15 + 16, 8, zlib.Z_DEFAULT_STRATEGY)
    st = co.compress(bytes(elf)) + co.flush()
    # file: header + stream + stock tail (verbatim from ps+pl)
    tail = bytes(s[ps + pl:])
    v = bytearray(s[:ps]) + st
    # pad stream region to pl if stream smaller, else append tail after stream
    if len(st) <= pl:
        v += b"\0" * (pl - len(st))
        v += tail
    else:
        v += tail  # stream grew into tail area; tail appended after (kernel_info offset breaks, but test)
    struct.pack_into("<I", v, 0x24c, len(st))
    struct.pack_into("<I", v, 0x260, 0x2a4a000)
    open(f"{W}/{name}.bzImage", "wb").write(bytes(v))
    print(f"built {name}: stream={len(st):#x} file={len(v):#x}")

build("R0_none", bytes(stock_elf))
# apply regions cumulatively
cur = bytearray(stock_elf)
for idx, (a, b) in enumerate(regions):
    cur[a:b] = rtb_elf[a:b]
    build(f"R{idx+1}", bytes(cur))
print("total regions:", len(regions))
PYEOF
run() {
  timeout 60 qemu-system-x86_64 -m 2048 -kernel "$2" \
    -append "console=ttyS0,115200 nokaslr loglevel=7" \
    -display none -serial "file:$W/$1.txt" -no-reboot >/dev/null 2>&1
  local c=$(stat -c%s "$W/$1.txt" 2>/dev/null || echo 0)
  echo "$1 rc=$? console=$c $(grep -m1 -oE 'Linux version [^ ]+|uncompression error|System halted' "$W/$1.txt" 2>/dev/null)"
}
for f in "$W"/R*.bzImage; do v=$(basename "$f" .bzImage); run "$v" "$f"; done
