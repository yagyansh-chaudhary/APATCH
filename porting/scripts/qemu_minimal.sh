#!/usr/bin/env bash
# Minimal patched image: stock elf + ONLY the phdr filesz bump (R1, which booted)
# recompressed with libdeflate -9 (boot-proven stream family) — but R1's zlib9
# stream fit the slot. ld9 of R1-elf will be ~0xe8fxxx, fits. Boot it.
# Also: full rtB elf but with the start_kernel HOOK reverted to stock (call site
# restored), keeping blob+phdr: does it boot? (tests whether the hook is the issue)
# And: full rtB elf with blob but hook reverted, trampoline removed.
set -u
W=/root/qmin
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
stock_elf = bytearray(do.decompress(bytes(s[ps:])))
do2 = zlib.decompressobj(47)
rtb_elf = bytearray(do2.decompress(rtb[ps:]))
phoff = struct.unpack("<Q", stock_elf[0x20:0x28])[0]
HOOK = 0x24afb05

def build(name, elf, comp="ld9"):
    tmp = tempfile.mkdtemp(); elfp = os.path.join(tmp, "v"); open(elfp, "wb").write(elf)
    if comp == "ld9":
        st = subprocess.run(["libdeflate-gzip", "-9", "-c", elfp], capture_output=True, timeout=900).stdout
    elif comp == "zlib9":
        co = zlib.compressobj(9, zlib.DEFLATED, 15 + 16, 8, zlib.Z_DEFAULT_STRATEGY)
        st = co.compress(bytes(elf)) + co.flush()
    else:
        st = subprocess.run(["gzip", "-9", "-n", "-c", elfp], capture_output=True).stdout
    fits = len(st) <= pl
    v = bytearray(s[:ps]) + st
    if fits:
        v += b"\0" * (pl - len(st)) + tail
    else:
        v += tail
    struct.pack_into("<I", v, 0x24c, len(st))
    struct.pack_into("<I", v, 0x260, 0x2a4a000)
    open(f"{W}/{name}.bzImage", "wb").write(bytes(v))
    print(f"built {name} [{comp}]: stream={len(st):#x} fits={fits}")

# M1: phdr bump only, ld9
m1 = bytearray(stock_elf)
struct.pack_into("<Q", m1, phoff + 32, 0x1ecb888)
struct.pack_into("<Q", m1, phoff + 40, 0x1ecb888)
build("M1_phdr_ld9", bytes(m1), "ld9")

# M2: full rtB elf but hook reverted to stock bytes, zlib9 (stream 0xea335e won't fit -> use ld9? ld9 of this ~0xe9da6d won't fit either). Use zlib9 with grow (tail appended) to at least test content:
m2 = bytearray(rtb_elf)
m2[HOOK:HOOK+5] = stock_elf[HOOK:HOOK+5]
build("M2_nohook_zlib9", bytes(m2), "zlib9")
build("M2_nohook_ld9", bytes(m2), "ld9")

# M3: full rtB elf, ld9
build("M3_full_ld9", bytes(rtb_elf), "ld9")
PYEOF
run() {
  timeout 60 qemu-system-x86_64 -m 2048 -kernel "$2" \
    -append "console=ttyS0,115200 nokaslr loglevel=7" \
    -display none -serial "file:$W/$1.txt" -no-reboot >/dev/null 2>&1
  local c=$(stat -c%s "$W/$1.txt" 2>/dev/null || echo 0)
  local first=$(grep -m1 -E "Linux version|uncompression error|System halted|KP x86" "$W/$1.txt" 2>/dev/null | head -c 100)
  echo "$1 console=$c | $first"
}
for v in M1_phdr_ld9 M2_nohook_zlib9 M2_nohook_ld9 M3_full_ld9; do
  [ -f "$W/$v.bzImage" ] && run "$v" "$W/$v.bzImage"
done
