#!/usr/bin/env bash
# Round 7: bisect libdeflate settings.
#  ld6/ld9/ld12 fail? test ld1, ld6, ld9. Also test "gzip --rsyncable", pigz if present,
#  and zlib with memLevel=9 + Z_FILTERED (close to gzip). And libdeflate with
#  --no-compress? no. Try libdeflate-gzip --rsyncable? Check its help.
set -u
W=/root/qemu7work
mkdir -p "$W"
BT="/mnt/c/Users/user/Desktop/apatch/APATCH PORT/porting/build/boottest"
libdeflate-gzip --help 2>&1 | head -30
python3 -I - "$BT/wsl2-kernel.bzImage" "$W" <<'PYEOF'
import struct, zlib, subprocess, os, sys, tempfile
stock_p, W = sys.argv[1], sys.argv[2]
s0 = open(stock_p, "rb").read()
s = bytearray(s0)
ps = 0x42c4
pl = struct.unpack("<I", s[0x24c:0x250])[0]
do = zlib.decompressobj(47)
elf = do.decompress(bytes(s[ps:]))
tmp = tempfile.mkdtemp(); elfp = os.path.join(tmp, "v"); open(elfp, "wb").write(elf)
cands = {
    "ld1": ["libdeflate-gzip", "-1", "-c"],
    "ld6": ["libdeflate-gzip", "-6", "-c"],
    "ld9": ["libdeflate-gzip", "-9", "-c"],
    "ld12": ["libdeflate-gzip", "-12", "-c"],
    "zlib9ml9": None,  # special
    "zlib9filtered": None,
    "gzip_rsync": ["gzip", "--rsyncable", "-9", "-n", "-c"],
}
streams = {}
for name, cmd in cands.items():
    if cmd is None: continue
    r = subprocess.run(cmd + [elfp], capture_output=True, timeout=900)
    streams[name] = r.stdout
    print(name, hex(len(r.stdout)))
# zlib variants
for name, ml, strat in (("zlib9ml9", 9, zlib.Z_DEFAULT_STRATEGY), ("zlib9filtered", 8, zlib.Z_FILTERED), ("zlib9rle", 8, zlib.Z_RLE)):
    co = zlib.compressobj(9, zlib.DEFLATED, 15 + 16, ml, strat)
    streams[name] = co.compress(elf) + co.flush()
    print(name, hex(len(streams[name])))

for name, st in streams.items():
    if len(st) > pl:
        print(name, "too big for slot, skip")
        continue
    v = bytearray(s0)
    v[ps:ps + len(st)] = st
    v[ps + len(st):ps + pl] = b"\0" * (pl - len(st))
    struct.pack_into("<I", v, 0x24c, len(st))
    open(f"{W}/{name}.bzImage", "wb").write(bytes(v))
    print("built", name, "plen=%#x" % len(st))
PYEOF

run() {
  timeout 45 qemu-system-x86_64 -m 2048 -kernel "$2" \
    -append "console=ttyS0,115200 nokaslr loglevel=7" \
    -display none -serial "file:$W/$1.txt" -no-reboot >/dev/null 2>&1
  echo "$1 rc=$? console=$(stat -c%s "$W/$1.txt" 2>/dev/null)"
}
for v in ld1 ld6 ld9 ld12 zlib9ml9 zlib9filtered zlib9rle gzip_rsync; do
  [ -f "$W/$v.bzImage" ] && run "$v" "$W/$v.bzImage"
done
