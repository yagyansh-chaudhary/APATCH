#!/usr/bin/env bash
# Decisive: patched elf + libdeflate -9 stream that GROWS past the slot into the
# tail, but with the tail PRESERVED by relocating it: file = header + stream +
# tail, file size grows to ps + len(stream) + len(tail). payload_length = stream
# len. init_size stock. kernel_info_offset field (0x268) still points at old
# absolute file offset 0xea4700 — which now falls INSIDE the stream. But the
# linuxboot path (qemu -kernel, no EFI) may not use kernel_info_offset... the
# boot stub copies kernel_info? Actually kernel_info is used by the EFI stub.
# With -kernel linuxboot, the stub is arch/x86/boot; it doesn't need kernel_info.
# BUT the earlier V0_stock (grown/shrunk file) failed — that had a SMALLER file.
# Here file is BIGGER. Test it.
set -u
W=/root/qgrow
mkdir -p "$W"
BT="/mnt/c/Users/user/Desktop/apatch/APATCH PORT/porting/build/boottest"
python3 -I - "$BT/wsl2-kernel.bzImage" "$BT/rtB-fit.bzImage" "$W" <<'PYEOF'
import struct, zlib, subprocess, os, sys, tempfile
stock_p, rtb_p, W = sys.argv[1], sys.argv[2], sys.argv[3]
s = bytearray(open(stock_p, "rb").read())
rtb = open(rtb_p, "rb").read()
ps = 0x42c4
pl = struct.unpack("<I", s[0x24c:0x250])[0]
tail = bytes(s[ps + pl:])
do = zlib.decompressobj(47)
elf = do.decompress(rtb[ps:])
tmp = tempfile.mkdtemp(); elfp = os.path.join(tmp, "v"); open(elfp, "wb").write(elf)
for name, cmd in (("ld9", ["libdeflate-gzip", "-9", "-c"]),
                  ("ld8", ["libdeflate-gzip", "-8", "-c"]),
                  ("zlib9", None)):
    if cmd is None:
        co = zlib.compressobj(9, zlib.DEFLATED, 15 + 16, 8, zlib.Z_DEFAULT_STRATEGY)
        st = co.compress(elf) + co.flush()
    else:
        st = subprocess.run(cmd + [elfp], capture_output=True, timeout=900).stdout
    v = bytearray(s[:ps]) + st + tail  # tail preserved right after stream
    struct.pack_into("<I", v, 0x24c, len(st))
    struct.pack_into("<I", v, 0x260, 0x2a4a000)
    struct.pack_into("<I", v, 0x1f4, (len(v) + 15) // 16)  # syssize for new size
    open(f"{W}/{name}_grow.bzImage", "wb").write(bytes(v))
    print(f"built {name}_grow: stream={len(st):#x} file={len(v):#x} (stock {len(s):#x})")
PYEOF
run() {
  timeout 60 qemu-system-x86_64 -m 2048 -kernel "$2" \
    -append "console=ttyS0,115200 nokaslr loglevel=7" \
    -display none -serial "file:$W/$1.txt" -no-reboot >/dev/null 2>&1
  local c=$(stat -c%s "$W/$1.txt" 2>/dev/null || echo 0)
  local first=$(grep -m1 -E "Linux version|uncompression error|System halted|KP x86" "$W/$1.txt" 2>/dev/null | head -c 100)
  echo "$1 console=$c | $first"
}
for v in ld8_grow ld9_grow zlib9_grow; do
  [ -f "$W/$v.bzImage" ] && run "$v" "$W/$v.bzImage"
done
