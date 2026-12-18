#!/usr/bin/env bash
# Round 10: the ONLY difference between working and failing images is the deflate
# stream content. Take the stock elf, compress with libdeflate -12 -> fails.
# Now: take the stock gzip stream and RE-ENCODE the same deflate data? Can't.
# Instead: patch the stock gzip stream minimally — flip ONE byte deep in the
# deflate data of the stock stream and see if qemu still boots (tests whether
# qemu's boot depends on CRC of payload? no CRC in boot path...).
# Actually: maybe qemu -kernel VERIFIES something? No.
#
# Decisive test: take the STOCK bzImage and replace the payload with a TRUNCATED
# stock stream + zeros (payload_length = stock pl): stream ends at 0xe978ae anyway.
# Instead: APPEND garbage after stock stream within pl: already B_lenplus booted.
#
# So the failing factor is the deflate stream BYTES. libdeflate -9 on stock elf
# BOOTED (ld9 in round7 had console=25397). libdeflate -12 on stock elf FAILED.
# zlib -9 gzip on stock elf BOOTED. gzip -9 -n BOOTS (it IS stock).
# => libdeflate levels 10/11/12 produce streams the kernel inflate rejects;
#    level <= 9 are fine. And on the PATCHED elf, only levels 10-12 fit the slot.
#
# Remaining options to fit the patched elf into the slot with a level<=9 stream:
#  - zopfli fails too (it's extreme).
#  - Try libdeflate -9 with different window? libdeflate -9 on patched = 0xe9da6d,
#    slot = 0xe978ae: over by 0x2abf (11KB). max_slot = 0xea613c: FITS with 0x26cf slack.
#    But round5 ld9_tailzero (plen=0xe9da6d, tail zeroed, init stock) had rc=0 console=0!
#    Hmm rc=0 but console empty — did it boot silently? rc=0 means qemu exited normally
#    within 60s... with -no-reboot and a panic it would exit nonzero? Actually stock
#    panics at rootfs and qemu exits rc=0 too. console=0 though...
#    Wait round5 used tail zeroed INCLUDING the PE/COFF region? No, tail zero from
#    ps+plen to EOF. The tail contains the last-4-byte CRC + padding — zeroed anyway.
#    But console=0 with rc=0: maybe it booted but serial file empty due to timing?
#    Re-run ld9_tailzero with longer timeout and check.
set -u
W=/root/qemu10work
mkdir -p "$W"
cp /root/qemu5work/ld9_tailzero.bzImage "$W/" 2>/dev/null
BT="/mnt/c/Users/user/Desktop/apatch/APATCH PORT/porting/build/boottest"
# rebuild patched-elf ld9 with tailzero, plen=0xe9da6d, init=stock, file=stock size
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
st = subprocess.run(["libdeflate-gzip", "-9", "-c", elfp], capture_output=True, timeout=900).stdout
print("ld9 patched stream", hex(len(st)), "max_slot", hex(len(s)-ps))
assert len(st) <= len(s) - ps
v = bytearray(s)
v[ps:ps+len(st)] = st
v[ps+len(st):] = b"\0" * (len(s) - ps - len(st))
struct.pack_into("<I", v, 0x24c, len(st))
struct.pack_into("<I", v, 0x260, 0x2a4a000)  # init_size stock (delta unchanged)
open(f"{W}/ld9p_tailzero.bzImage", "wb").write(bytes(v))
print("built ld9p_tailzero plen=%#x" % len(st))
# also with tail VERBATIM (only zero up to old pl)
v2 = bytearray(s)
v2[ps:ps+len(st)] = st
if len(st) < pl:
    v2[ps+len(st):ps+pl] = b"\0" * (pl - len(st))
# if st > pl, it overwrote part of the tail; restore tail beyond ps+pl? it grew into tail:
# tail region [ps+pl, EOF) now partially overwritten by stream. To keep tail verbatim
# we would need st <= pl. st=0xe9da6d > pl=0xe978ae, so it grows into tail by 0x2abf.
# That's fine: tail's first 0x2abf bytes get overwritten. Keep the REST of tail verbatim:
struct.pack_into("<I", v2, 0x24c, len(st))
struct.pack_into("<I", v2, 0x260, 0x2a4a000)
open(f"{W}/ld9p_tailkeep.bzImage", "wb").write(bytes(v2))
print("built ld9p_tailkeep plen=%#x" % len(st))
PYEOF
run() {
  timeout 90 qemu-system-x86_64 -m 2048 -kernel "$2" \
    -append "console=ttyS0,115200 nokaslr loglevel=7" \
    -display none -serial "file:$W/$1.txt" -no-reboot >/dev/null 2>&1
  echo "$1 rc=$? console=$(stat -c%s "$W/$1.txt" 2>/dev/null)"
  grep -m3 -E "Linux version|KP x86|uncompression error|System halted" "$W/$1.txt" 2>/dev/null
}
run ld9p_tailzero "$W/ld9p_tailzero.bzImage"
run ld9p_tailkeep "$W/ld9p_tailkeep.bzImage"
