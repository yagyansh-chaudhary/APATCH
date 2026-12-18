#!/usr/bin/env bash
# Round 6: isolate further.
#  A) stock file with ONLY payload_length rewritten to a SMALLER value that still
#     covers the whole stock stream? stock stream IS pl; instead shrink by 0x100:
#     payload_length = pl - 0x100 -> stream truncated -> should fail if header matters.
#  B) stock file with payload_length = pl + 0xe88e (whole tail) and tail intact:
#     header claims more, stream ends earlier -> boots? (tests trailing-data tolerance)
#  C) stock file with init_size changed to delta-only (0x2a30000): does it boot?
#  D) stock file with syssize changed +1: boot?
#  E) stock_ld12k but WITHOUT init_size change (init_size stays stock 0x2a4a000):
#     (round2 stock_ld12k kept init_size stock and still failed, so already covered)
#  F) ld12 stream of the STOCK elf (unpatched) with payload_length=len: does the
#     ld12 stream boot at all in qemu?  (round2 said no; repeat with tail-keep, init stock)
set -u
W=/root/qemu6work
mkdir -p "$W"
BT="/mnt/c/Users/user/Desktop/apatch/APATCH PORT/porting/build/boottest"
python3 -I - "$BT/wsl2-kernel.bzImage" "$W" <<'PYEOF'
import struct, zlib, subprocess, os, sys, tempfile
stock_p, W = sys.argv[1], sys.argv[2]
s0 = open(stock_p, "rb").read()
s = bytearray(s0)
ps = 0x42c4
pl = struct.unpack("<I", s[0x24c:0x250])[0]

def w(name, mod):
    v = bytearray(s0)
    mod(v)
    open(f"{W}/{name}.bzImage", "wb").write(bytes(v))
    print("built", name)

w("A_lenminus", lambda v: struct.pack_into("<I", v, 0x24c, pl - 0x100))
w("B_lenplus",  lambda v: struct.pack_into("<I", v, 0x24c, pl + 0xe88e))
w("C_initdelta", lambda v: struct.pack_into("<I", v, 0x260, 0x2a30000))
w("D_syssize1", lambda v: struct.pack_into("<I", v, 0x1f4, 0xea640 + 1))

# F) stock elf recompressed with ld12, tail-keep, header plen=len, init stock
do = zlib.decompressobj(47)
elf = do.decompress(bytes(s[ps:]))
tmp = tempfile.mkdtemp(); elfp = os.path.join(tmp, "v"); open(elfp, "wb").write(elf)
ld = subprocess.run(["libdeflate-gzip", "-12", "-c", elfp], capture_output=True).stdout
v = bytearray(s0)
v[ps:ps + len(ld)] = ld
v[ps + len(ld):ps + pl] = b"\0" * (pl - len(ld))
struct.pack_into("<I", v, 0x24c, len(ld))
# init_size stays stock
open(f"{W}/F_stockelf_ld12.bzImage", "wb").write(bytes(v))
print("built F_stockelf_ld12 plen=%#x" % len(ld))

# G) stock elf recompressed with zlib -9 gzip (in-process equivalent), tail-keep
co = zlib.compressobj(9, zlib.DEFLATED, 15 + 16, 8, zlib.Z_DEFAULT_STRATEGY)
zg = co.compress(elf) + co.flush()
v = bytearray(s0)
v[ps:ps + len(zg)] = zg
v[ps + len(zg):ps + pl] = b"\0" * (pl - len(zg))
struct.pack_into("<I", v, 0x24c, len(zg))
open(f"{W}/G_stockelf_zlib9.bzImage", "wb").write(bytes(v))
print("built G_stockelf_zlib9 plen=%#x" % len(zg))
PYEOF

run() {
  timeout 60 qemu-system-x86_64 -m 2048 -kernel "$2" \
    -append "console=ttyS0,115200 nokaslr loglevel=7" \
    -display none -serial "file:$W/$1.txt" -no-reboot >/dev/null 2>&1
  echo "$1 rc=$? console=$(stat -c%s "$W/$1.txt" 2>/dev/null)"
  head -2 "$W/$1.txt" 2>/dev/null
}
run stock_ctrl "$BT/wsl2-kernel.bzImage"
for v in A_lenminus B_lenplus C_initdelta D_syssize1 F_stockelf_ld12 G_stockelf_zlib9; do
  [ -f "$W/$v.bzImage" ] && run "$v" "$W/$v.bzImage"
done
