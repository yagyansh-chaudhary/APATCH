#!/usr/bin/env bash
# Round 8: compare gzip -9 -n vs libdeflate -9 streams of the SAME stock elf,
# find the first block where they diverge structurally (using deflate_walk),
# and test a "hybrid": gzip -9 -n stream but with libdeflate's smaller size?
# Simpler decisive tests:
#  1) zlib -9 with memLevel=8, strategy=Z_DEFAULT_STRATEGY but FORCE static/dynamic?
#     Actually G_stockelf_zlib9 (zlib -9 gzip, OS=3 hdr) BOOTED. So zlib streams are fine.
#     libdeflate -9 and -12 fail; libdeflate -6 too big; ld1 too big.
#     => Only need a stream that (a) boots in qemu, (b) fits slot.
#     zlib -9 gzip of PATCHED elf = 0xea335e (from earlier) — TOO BIG for slot 0xe978ae.
#     gzip -9 -n of patched elf = 0xea6244 — too big for slot, fits max_slot? 0xea6244 > 0xea613c no.
#     zlib memLevel=9 patched = 0xe9b8ae — bigger than slot by 0x2000.
#  2) What about zlib with level 9 + memLevel 9 + Z_FILTERED on patched elf? bigger.
#  3) Reduce ELF size? No.
#  4) KEY IDEA: the stock stream is gzip -9 -n of the STOCK elf (0xe978ae). The patched
#     elf differs in only 8 ranges / ~104KB. gzip -9 -n of patched = 0xea6244 (+0x7c8fe).
#     We need <= 0xe978ae (slot) or <= 0xea613c (max_slot, file-size-capped).
#     Options that fit max_slot AND boot: NONE of gzip/zlib. ld9 fits slot (0xe8f02f < 0xe978ae)
#     but FAILS qemu. zopfli fits but fails.
#  5) Test: does libdeflate -9 stream boot when payload_length is EXACT (yes, tested, rc=0 console=25397!)
#     WAIT — ld9 rc=0 console=25397 means ld9 BOOTED! rc=0 and console has content.
#     Only ld12 failed. So libdeflate -9 works, -12 doesn't!
#     So the fix: use libdeflate -9 (or lower) which fits the slot AND boots.
#  Let me confirm ld9 console shows Linux version, and check the patched-elf ld9 size:
set -u
W=/root/qemu7work
head -3 "$W/ld9.txt"
echo ===
# patched elf with ld9:
BT="/mnt/c/Users/user/Desktop/apatch/APATCH PORT/porting/build/boottest"
python3 -I - "$BT/wsl2-kernel.bzImage" "$BT/rtB-fit.bzImage" /root/qemu8work <<'PYEOF'
import struct, zlib, subprocess, os, sys, tempfile
stock_p, rtb_p, W = sys.argv[1], sys.argv[2], sys.argv[3]
os.makedirs(W, exist_ok=True)
s = bytearray(open(stock_p, "rb").read())
rtb = open(rtb_p, "rb").read()
ps = 0x42c4
pl = struct.unpack("<I", s[0x24c:0x250])[0]
do = zlib.decompressobj(47)
elf = do.decompress(rtb[ps:])
tmp = tempfile.mkdtemp(); elfp = os.path.join(tmp, "v"); open(elfp, "wb").write(elf)
for name, cmd in (("ld9", ["libdeflate-gzip", "-9", "-c"]), ("ld8", ["libdeflate-gzip", "-8", "-c"]), ("ld10", ["libdeflate-gzip", "-10", "-c"]), ("ld11", ["libdeflate-gzip", "-11", "-c"])):
    st = subprocess.run(cmd + [elfp], capture_output=True, timeout=900).stdout
    print(name, hex(len(st)), "fits slot", len(st) <= pl, "fits max", len(st) <= len(s) - ps)
    if len(st) <= len(s) - ps:
        v = bytearray(s)
        v[ps:ps + len(st)] = st
        v[ps + len(st):] = b"\0" * (len(s) - ps - len(st))
        struct.pack_into("<I", v, 0x24c, len(st))
        struct.pack_into("<I", v, 0x260, 0x2a4a000)
        open(f"{W}/{name}_patched.bzImage", "wb").write(bytes(v))
        print("built", name + "_patched")
PYEOF
run() {
  timeout 60 qemu-system-x86_64 -m 2048 -kernel "$2" \
    -append "console=ttyS0,115200 nokaslr loglevel=7" \
    -display none -serial "file:$W/$1.txt" -no-reboot >/dev/null 2>&1
  echo "$1 rc=$? console=$(stat -c%s "$W/$1.txt" 2>/dev/null)"
  grep -m2 "Linux version\|KP x86\|uncompression" "$W/$1.txt" 2>/dev/null
}
for v in ld8_patched ld9_patched ld10_patched ld11_patched; do
  [ -f "$W/$v.bzImage" ] && run "$v" "$W/$v.bzImage"
done
