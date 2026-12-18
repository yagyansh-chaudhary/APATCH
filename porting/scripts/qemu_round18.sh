#!/usr/bin/env bash
# Round 18: systematic qemu matrix. For the PATCHED elf (rtB), build images with:
#   stream in {ld9, ld10, ld12, gz9, zlib9}, header payload_length = stream len,
#   tail: verbatim if stream <= stock pl else zero-from-stream-end (clobbers
#   kernel_info), init_size = stock. File size = stock size always.
# Run each with nokaslr, 60s, record console size + first lines.
# Also run stock_ld9 (stock elf + ld9 stream, tail-keep) again to reconfirm ld9 boots.
set -u
W=/root/qemu18work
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
elf = do.decompress(rtb[ps:])
do2 = zlib.decompressobj(47)
stock_elf = do2.decompress(bytes(s[ps:]))
tmp = tempfile.mkdtemp(); elfp = os.path.join(tmp, "v"); open(elfp, "wb").write(elf)
stockfp = os.path.join(tmp, "s"); open(stockfp, "wb").write(stock_elf)

def mk(name, stream, base):
    v = bytearray(base)
    n = len(stream)
    if n > pl:
        # grows into tail: overwrite [ps, ps+n), keep rest of tail verbatim if fits
        if ps + n > len(v):
            print(f"  {name}: stream too big for file, skip"); return
        v[ps:ps+n] = stream
        # tail beyond ps+n stays verbatim
    else:
        v[ps:ps+n] = stream
        v[ps+n:ps+pl] = b"\0" * (pl - n)  # zero pad within slot
    struct.pack_into("<I", v, 0x24c, n)
    struct.pack_into("<I", v, 0x260, 0x2a4a000)
    open(f"{W}/{name}.bzImage", "wb").write(bytes(v))
    print(f"built {name}: plen={n:#x} (slot {pl:#x})")

for tag, src in (("p", elfp), ("s", stockfp)):
    for name, cmd in (("ld9", ["libdeflate-gzip", "-9", "-c"]),
                      ("ld10", ["libdeflate-gzip", "-10", "-c"]),
                      ("ld12", ["libdeflate-gzip", "-12", "-c"])):
        st = subprocess.run(cmd + [src], capture_output=True, timeout=900).stdout
        mk(f"{tag}_{name}", st, s)
    gz = subprocess.run(["gzip", "-9", "-n", "-c", src], capture_output=True, timeout=600).stdout
    mk(f"{tag}_gz9", gz, s)
    co = zlib.compressobj(9, zlib.DEFLATED, 15 + 16, 8, zlib.Z_DEFAULT_STRATEGY)
    zg = co.compress(open(src, "rb").read()) + co.flush()
    mk(f"{tag}_zlib9", zg, s)
PYEOF
run() {
  timeout 60 qemu-system-x86_64 -m 2048 -kernel "$2" \
    -append "console=ttyS0,115200 nokaslr loglevel=7" \
    -display none -serial "file:$W/$1.txt" -no-reboot >/dev/null 2>&1
  local c=$(stat -c%s "$W/$1.txt" 2>/dev/null || echo 0)
  echo "$1 rc=$? console=$c $(grep -m1 -oE 'Linux version [^ ]+|uncompression error|System halted|KP x86[^ ]*' "$W/$1.txt" 2>/dev/null)"
}
for v in s_ld9 s_ld10 s_ld12 s_gz9 s_zlib9 p_ld9 p_ld10 p_ld12 p_gz9 p_zlib9; do
  [ -f "$W/$v.bzImage" ] && run "$v" "$W/$v.bzImage"
done
