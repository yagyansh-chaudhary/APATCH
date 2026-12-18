#!/usr/bin/env bash
# Round 3: test zopfli (smallest) on stock with tail-verbatim + header fix.
set -u
BT="/mnt/c/Users/user/Desktop/apatch/APATCH PORT/porting/build/boottest"
W=/root/qemu3work
python3 -I - "$BT/wsl2-kernel.bzImage" "$W" <<'PYEOF'
import struct, zlib, subprocess, os, sys, tempfile
stock_p, W = sys.argv[1], sys.argv[2]
s = bytearray(open(stock_p, "rb").read())
ps = 0x42c4
pl = struct.unpack("<I", s[0x24c:0x250])[0]
do = zlib.decompressobj(47)
elf = do.decompress(bytes(s[ps:]))
tmp = tempfile.mkdtemp()
elfp = os.path.join(tmp, "v"); open(elfp, "wb").write(elf)
zop = subprocess.run(["zopfli", "--gzip", "-c", "--i", "1000", elfp], capture_output=True, timeout=900).stdout
print("zopfli len", hex(len(zop)), "fits slot", len(zop) <= pl)
v = bytearray(s)
v[ps:ps + len(zop)] = zop
v[ps + len(zop):ps + pl] = b"\0" * (pl - len(zop))
struct.pack_into("<I", v, 0x24c, len(zop))
open(f"{W}/stock_zop.bzImage", "wb").write(bytes(v))
print("stock_zop: payload_length=%#x" % len(zop))
PYEOF
run() {
  timeout 60 qemu-system-x86_64 -m 2048 -kernel "$2" \
    -append "console=ttyS0,115200 nokaslr loglevel=7" \
    -display none -serial "file:$W/$1.txt" -no-reboot >/dev/null 2>&1
  echo "$1 rc=$? console=$(stat -c%s "$W/$1.txt" 2>/dev/null)"
  head -3 "$W/$1.txt" 2>/dev/null
}
[ -f "$W/stock_zop.bzImage" ] && run stock_zop "$W/stock_zop.bzImage"
