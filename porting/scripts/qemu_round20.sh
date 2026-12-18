#!/usr/bin/env bash
# Round 20: R1 (phdr bump only) boots. R2 (blob region 0x20910d0..0x20aeb83) breaks.
# The blob is written at flat offset 0x20910d0-0x200000 = ... in the ELF file at
# 0x20910d0 (inside ph0: off 0x200000 + filesz). The phdr filesz was bumped in R1
# to 0x1ecb888, so file offset 0x20910d0 is within ph0 (0x200000..0x20cb888). OK.
# Hypothesis: the blob contains the preset with absolute-ish values or the
# trampoline/call site referencing addresses that, after the kernel's own
# relocation (handle_relocations), get corrupted — but a fault that early (no
# console at all) suggests the DECOMPRESSOR itself crashed: parse_elf or
# handle_relocations on the extended phdr. OR the blob region overlaps something
# the decompressor uses (e.g. the ZO piggy's z_output_len area?).
#
# Bisect WITHIN R2's region: apply sub-chunks of 0x20910d0..0x20aeb83 (e.g. 16KB
# chunks) cumulatively, find the smallest chunk that breaks boot.
set -u
W=/root/qemu20work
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
stock_elf = bytearray(do.decompress(bytes(s[ps:])))
do2 = zlib.decompressobj(47)
rtb_elf = do2.decompress(rtb[ps:])

# R1 base: phdr bump only
base = bytearray(stock_elf)
phoff = struct.unpack("<Q", base[0x20:0x28])[0]
struct.pack_into("<Q", base, phoff + 32, 0x1ecb888)
struct.pack_into("<Q", base, phoff + 40, 0x1ecb888)

A, B = 0x20910d0, 0x20aeb83
CHUNK = 0x4000  # 16KB
chunks = [(a, min(a + CHUNK, B)) for a in range(A, B, CHUNK)]
print(f"region {A:#x}..{B:#x} in {len(chunks)} chunks")

def build(name, elf):
    tmp = tempfile.mkdtemp(); elfp = os.path.join(tmp, "v"); open(elfp, "wb").write(elf)
    co = zlib.compressobj(9, zlib.DEFLATED, 15 + 16, 8, zlib.Z_DEFAULT_STRATEGY)
    st = co.compress(bytes(elf)) + co.flush()
    tail = bytes(s[ps + pl:])
    v = bytearray(s[:ps]) + st
    if len(st) <= pl:
        v += b"\0" * (pl - len(st)) + tail
    else:
        v += tail
    struct.pack_into("<I", v, 0x24c, len(st))
    struct.pack_into("<I", v, 0x260, 0x2a4a000)
    open(f"{W}/{name}.bzImage", "wb").write(bytes(v))

cur = bytearray(base)
for i, (a, b) in enumerate(chunks):
    cur[a:b] = rtb_elf[a:b]
    build(f"C{i:03d}", bytes(cur))
print("built", len(chunks), "variants")
PYEOF
# boot only a sample first: C000, C010, C050, C100(last) to see where it breaks
run() {
  timeout 45 qemu-system-x86_64 -m 2048 -kernel "$2" \
    -append "console=ttyS0,115200 nokaslr loglevel=7" \
    -display none -serial "file:$W/$1.txt" -no-reboot >/dev/null 2>&1
  local c=$(stat -c%s "$W/$1.txt" 2>/dev/null || echo 0)
  echo "$1 console=$c $(grep -m1 -oE 'Linux version [^ ]+|uncompression error' "$W/$1.txt" 2>/dev/null)"
}
ls "$W"/C*.bzImage | wc -l
for i in 000 005 010 020 030 040 050 060 070; do
  f="$W/C${i}.bzImage"
  [ -f "$f" ] && run "C${i}" "$f"
done
# last chunk
last=$(ls "$W"/C*.bzImage | tail -1)
run "CLAST" "$last"
