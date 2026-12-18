#!/usr/bin/env bash
# Round 13: build a MINIMAL patched image: take stock, decompress elf, change ONLY
# the phdr filesz bump (like rtB), recompress with gzip -9 -n (won't fit slot...)
# Instead: change NOTHING in the ELF but recompress with gzip -9 -n -> identical to
# stock (booted). Then change one byte in .text -> gzip -9 -n (0xea62xx too big for
# slot but fits max_slot? 0xea6244 > 0xea613c, no). Use libdeflate -9 (fits max).
# Actually simpler: does a PATCHED-elf image boot if we use gzip -9 -n stream and
# GROW the file (payload_length = 0xea6244, file size = ps + 0xea6244 + 4)?
# qemu -kernel doesn't care about file size; HCS does. For DEBUGGING the boot bug,
# file size doesn't matter. Test that first: if gzip -9 -n of patched elf (file
# grown) boots, then the ld9 failure is stream-related; if it ALSO triple-faults,
# the bug is in the patched ELF / init_size, not the compressor.
set -u
W=/root/qemu13work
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
tmp = tempfile.mkdtemp(); elfp = os.path.join(tmp, "v"); open(elfp, "wb").write(elf)
gz = subprocess.run(["gzip", "-9", "-n", "-c", elfp], capture_output=True, timeout=600).stdout
print("gzip9 patched stream:", hex(len(gz)))
# build a GROWN image: header + stream + zero pad to 16 + crc-ish 4 zero bytes
v = bytearray(s[:ps])
v += gz
while len(v) % 16: v += b"\0"
v += b"\0" * 4
struct.pack_into("<I", v, 0x24c, len(gz))
struct.pack_into("<I", v, 0x260, 0x2a4a000)
struct.pack_into("<I", v, 0x1f4, (len(v) + 15) // 16)  # syssize
open(f"{W}/gz9p_grown.bzImage", "wb").write(bytes(v))
print("built gz9p_grown file=%#x plen=%#x" % (len(v), len(gz)))
PYEOF
run() {
  timeout 90 qemu-system-x86_64 -m 2048 -kernel "$2" \
    -append "console=ttyS0,115200 nokaslr loglevel=7" \
    -display none -serial "file:$W/$1.txt" -no-reboot >/dev/null 2>&1
  echo "$1 rc=$? console=$(stat -c%s "$W/$1.txt" 2>/dev/null)"
  grep -m3 -E "Linux version|KP x86|uncompression error|System halted" "$W/$1.txt" 2>/dev/null
}
run gz9p_grown "$W/gz9p_grown.bzImage"
