#!/usr/bin/env bash
# Round 14: bisect WHICH part of the patched ELF breaks the boot.
# Build patched-elf variants, each gzip -9 -n recompressed, file grown, boot:
#  V0: stock elf, recompressed gzip -9 -n (should be byte-identical stream -> boots)
#  V1: stock elf with ONLY ph0 filesz/memsz bumped (0x1e910cc -> 0x1ecb888),
#      file gap zeroed (it was zeros) -> does segment-extension alone break boot?
#  V2: V1 + kpimg blob written into the gap at payload_flat_offset (zeros otherwise)
#  V3: V2 + trampoline bytes
#  V4: V3 + start_kernel call site patch (full rtB elf) = gz9p_grown (fails)
set -u
W=/root/qemu14work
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
stock_elf = do.decompress(bytes(s[ps:]))
do2 = zlib.decompressobj(47)
rtb_elf = do2.decompress(rtb[ps:])

def phdrs(e):
    phoff = struct.unpack("<Q", e[0x20:0x28])[0]
    phnum = struct.unpack("<H", e[0x38:0x3a])[0]
    phent = struct.unpack("<H", e[0x36:0x38])[0]
    return phoff, phent, phnum

def build(name, elf):
    tmp = tempfile.mkdtemp(); elfp = os.path.join(tmp, "v"); open(elfp, "wb").write(elf)
    gz = subprocess.run(["gzip", "-9", "-n", "-c", elfp], capture_output=True, timeout=600).stdout
    v = bytearray(s[:ps]) + gz
    while len(v) % 16: v += b"\0"
    v += b"\0" * 4
    struct.pack_into("<I", v, 0x24c, len(gz))
    struct.pack_into("<I", v, 0x260, 0x2a4a000)
    struct.pack_into("<I", v, 0x1f4, (len(v) + 15) // 16)
    open(f"{W}/{name}.bzImage", "wb").write(bytes(v))
    print(f"built {name}: elf={len(elf):#x} gz={len(gz):#x}")

# V0: stock elf recompressed
build("V0_stock", stock_elf)

# V1: only phdr bump
v1 = bytearray(stock_elf)
phoff, phent, phnum = phdrs(stock_elf)
ph0 = phoff  # first phdr
off, va, pa, fsz, msz, al = struct.unpack("<QQQQQQ", v1[ph0+8:ph0+56])
new_fsz = 0x1ecb888
struct.pack_into("<Q", v1, ph0+32, new_fsz)  # p_filesz
struct.pack_into("<Q", v1, ph0+40, new_fsz)  # p_memsz
build("V1_phdrbump", bytes(v1))

# find diff regions between stock and rtb elf
diffs = []
in_diff = False
start = 0
for i in range(min(len(stock_elf), len(rtb_elf))):
    if stock_elf[i] != rtb_elf[i]:
        if not in_diff:
            in_diff = True; start = i
    else:
        if in_diff:
            in_diff = False; diffs.append((start, i))
if in_diff: diffs.append((start, len(stock_elf)))
print("diff regions:", [(hex(a), hex(b)) for a, b in diffs])

# V2: apply only the phdr bump + the big gap blob region (payload injection) but not hook
v2 = bytearray(stock_elf)
struct.pack_into("<Q", v2, ph0+32, new_fsz)
struct.pack_into("<Q", v2, ph0+40, new_fsz)
for a, b in diffs:
    # skip phdr region (already applied) and the hook site (near end)
    if a == 0x60: continue
    v2[a:b] = rtb_elf[a:b]
# revert hook site: find it - the last diff region(s)
# apply all diffs except phdr; that includes hook. Build V2 = all diffs except phdr+hook:
v2b = bytearray(stock_elf)
for a, b in diffs:
    if a <= 0x60 < b: continue
    v2b[a:b] = rtb_elf[a:b]
# now find hook region: diffs with start > 0x2000000 probably
hook_regions = [(a, b) for a, b in diffs if a >= 0x2000000]
print("hook-ish regions:", [(hex(a), hex(b)) for a, b in hook_regions])
for a, b in hook_regions:
    v2b[a:b] = stock_elf[a:b]  # revert hook
build("V2_blobonly", bytes(v2b))

# V3: full rtB elf
build("V3_full", rtb_elf)
PYEOF
run() {
  timeout 90 qemu-system-x86_64 -m 2048 -kernel "$2" \
    -append "console=ttyS0,115200 nokaslr loglevel=7" \
    -display none -serial "file:$W/$1.txt" -no-reboot >/dev/null 2>&1
  echo "$1 rc=$? console=$(stat -c%s "$W/$1.txt" 2>/dev/null)"
  grep -m3 -E "Linux version|KP x86|uncompression error|System halted" "$W/$1.txt" 2>/dev/null
}
for v in V0_stock V1_phdrbump V2_blobonly V3_full; do
  run "$v" "$W/$v.bzImage"
done
