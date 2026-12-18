#!/usr/bin/env bash
# Round 2: use the CORRECT init_size (0x2a4a000 stock value worked for stock;
# note rtB_hdrfix used init=delta+0x1a000 = 0x2a4a000 too). Zero console even for
# stock_gz9/stock_ld12 means the tail-zeroing broke something else. Likely cause:
# build.c writes a CRC32 as the LAST 4 BYTES of the file (sys_size*16 includes +4),
# and the tail I zeroed included that CRC + possibly the PE/COFF relocation area?
# Actually the tail (0xe88e bytes) contains CODE (we saw 31 c0 48 8d... = the
# setup tail / EFI stub code?). Wait, tail starts at 0xe9bb72 and the file is
# 0xeaa400; the setup header said payload_length=0xe978ae ending at 0xe9bb72, so
# the last 0xe88e bytes are beyond the payload: that is the CRC + padding region
# per build.c (sys_size*16 - 4 .. +4). But we saw x86 code bytes there (31 c0 ...).
# Hmm, those bytes at tail+0xe: could be the efi PE relocation? Let's diff stock
# vs stock_gz9 file tail to see what we zeroed. Also try: keep tail VERBATIM,
# only overwrite payload region with new stream + zero padding, fix header.
set -u
BT="/mnt/c/Users/user/Desktop/apatch/APATCH PORT/porting/build/boottest"
W=/root/qemu3work
python3 -I - "$BT/wsl2-kernel.bzImage" "$W" <<'PYEOF'
import struct, zlib, subprocess, os, sys, tempfile
stock_p, W = sys.argv[1], sys.argv[2]
s = bytearray(open(stock_p, "rb").read())
prot = (s[0x1f1] or 4 + 1) * 512
ps = 0x42c4
pl = struct.unpack("<I", s[0x24c:0x250])[0]
do = zlib.decompressobj(47)
elf = do.decompress(bytes(s[ps:]))
tmp = tempfile.mkdtemp()
elfp = os.path.join(tmp, "v"); open(elfp, "wb").write(elf)
ld = subprocess.run(["libdeflate-gzip", "-12", "-c", elfp], capture_output=True).stdout
gz = subprocess.run(["gzip", "-9", "-n", "-c", elfp], capture_output=True).stdout
# variant A: keep tail verbatim, overwrite [ps, ps+len(stream)) with stream,
# zero [ps+len(stream), ps+pl), fix payload_length=len(stream), keep init_size stock
for name, stream in (("ld12k", ld), ("gz9k", gz)):
    if len(stream) > pl:
        print(name, "stream bigger than stock slot, skip keep-tail variant")
        continue
    v = bytearray(s)
    v[ps:ps + len(stream)] = stream
    v[ps + len(stream):ps + pl] = b"\0" * (pl - len(stream))
    # tail [ps+pl:] untouched
    struct.pack_into("<I", v, 0x24c, len(stream))
    # init_size stays stock 0x2a4a000
    open(f"{W}/stock_{name}.bzImage", "wb").write(bytes(v))
    print(f"stock_{name}: payload_length={len(stream):#x} init_size=stock tail-verbatim")
PYEOF

run() {
  timeout 60 qemu-system-x86_64 -m 2048 -kernel "$2" \
    -append "console=ttyS0,115200 nokaslr loglevel=7" \
    -display none -serial "file:$W/$1.txt" -no-reboot >/dev/null 2>&1
  echo "$1 rc=$? console=$(stat -c%s "$W/$1.txt" 2>/dev/null)"
  head -3 "$W/$1.txt" 2>/dev/null
}
run stock_ctrl2 "$BT/wsl2-kernel.bzImage"
[ -f "$W/stock_ld12k.bzImage" ] && run stock_ld12k "$W/stock_ld12k.bzImage"
[ -f "$W/stock_gz9k.bzImage" ] && run stock_gz9k "$W/stock_gz9k.bzImage"
