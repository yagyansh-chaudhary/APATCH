#!/usr/bin/env bash
# Control: does the SHVED stock elf (truncated, shoff=0) still boot? If yes, the
# shave is boot-safe and the p_* failure is about the blob content. If no, the
# shave breaks boot (parse_elf may need shdrs? it uses phdrs only...).
set -u
W=/root/qshave
BT="/mnt/c/Users/user/Desktop/apatch/APATCH PORT/porting/build/boottest"
python3 -I - "$BT/wsl2-kernel.bzImage" "$W" <<'PYEOF'
import struct, zlib, subprocess, os, sys, tempfile
stock_p, W = sys.argv[1], sys.argv[2]
s = bytearray(open(stock_p, "rb").read())
ps = 0x42c4
pl = struct.unpack("<I", s[0x24c:0x250])[0]
tail = bytes(s[ps + pl:])
do = zlib.decompressobj(47)
stock_elf = bytearray(do.decompress(bytes(s[ps:])))
v = bytearray(stock_elf[:0x28a9000])
struct.pack_into("<Q", v, 0x28, 0)
struct.pack_into("<H", v, 0x3c, 0)
struct.pack_into("<H", v, 0x3e, 0)
tmp = tempfile.mkdtemp(); elfp = os.path.join(tmp, "v"); open(elfp, "wb").write(bytes(v))
st = subprocess.run(["libdeflate-gzip", "-9", "-c", elfp], capture_output=True, timeout=900).stdout
print("shaved stock ld9 stream", hex(len(st)), "fits", len(st) <= pl)
vv = bytearray(s[:ps]) + st + b"\0" * (pl - len(st)) + tail
struct.pack_into("<I", vv, 0x24c, len(st))
struct.pack_into("<I", vv, 0x260, 0x2a4a000)
open(f"{W}/shaved_stock_ld9.bzImage", "wb").write(bytes(vv))
print("built shaved_stock_ld9")
PYEOF
run() {
  timeout 60 qemu-system-x86_64 -m 2048 -kernel "$2" \
    -append "console=ttyS0,115200 nokaslr loglevel=7" \
    -display none -serial "file:$W/$1.txt" -no-reboot >/dev/null 2>&1
  local c=$(stat -c%s "$W/$1.txt" 2>/dev/null || echo 0)
  local first=$(grep -m1 -E "Linux version|uncompression error|System halted" "$W/$1.txt" 2>/dev/null | head -c 80)
  echo "$1 console=$c | $first"
}
run shaved_stock "$W/shaved_stock_ld9.bzImage"
