#!/usr/bin/env bash
# Patched elf with ld9 = 0xe9da6d, slot = 0xe978ae, over by 0x26bf (9903 B).
# Shave the ELF: zero out the section header table (e_shoff area) and e_shnum —
# the boot decompressor only reads phdrs. Also try removing the trailing
# non-alloc data after the last PT_LOAD file end (shdrs etc). Measure ld9 stream
# size after each shave; boot the first that fits.
set -u
W=/root/qshave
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
rtb_elf = bytearray(do.decompress(rtb[ps:]))
PL = pl

def ld9(elf):
    tmp = tempfile.mkdtemp(); elfp = os.path.join(tmp, "v"); open(elfp, "wb").write(elf)
    return subprocess.run(["libdeflate-gzip", "-9", "-c", elfp], capture_output=True, timeout=900).stdout

def build(name, elf, st):
    v = bytearray(s[:ps]) + st
    if len(st) <= PL:
        v += b"\0" * (PL - len(st)) + tail
    else:
        v += tail
    struct.pack_into("<I", v, 0x24c, len(st))
    struct.pack_into("<I", v, 0x260, 0x2a4a000)
    open(f"{W}/{name}.bzImage", "wb").write(bytes(v))
    print(f"built {name}: stream={len(st):#x} fits={len(st)<=PL} file={len(v):#x}")

# V-shave1: zero the section header table (keep e_shoff but zero entries), set e_shnum=0, e_shstrndx=0
v = bytearray(rtb_elf)
shoff = struct.unpack("<Q", v[0x28:0x30])[0]
shnum = struct.unpack("<H", v[0x3c:0x3e])[0]
print("shoff", hex(shoff), "shnum", shnum, "elf size", hex(len(v)))
if shoff and shoff + shnum * 64 <= len(v):
    v[shoff:shoff + shnum * 64] = b"\0" * (shnum * 64)
struct.pack_into("<H", v, 0x3c, 0)  # e_shnum
struct.pack_into("<H", v, 0x3e, 0)  # e_shstrndx
st = ld9(bytes(v))
print("shave1 ld9 stream", hex(len(st)), "fits", len(st) <= PL)
if len(st) <= PL:
    build("shave1", bytes(v), st)

# V-shave2: truncate the file at the end of the last PT_LOAD file data + small margin
# last PT_LOAD file end: ph1 off 0x2200000 + filesz 0x6a8000 = 0x28a8000. ELF size 0x29ae788.
# The region [0x28a8000, 0x29ae788) is section headers / non-alloc. Zero it and truncate.
v2 = bytearray(rtb_elf[:0x28a8000 + 0x1000])  # keep a margin
# fix e_shoff etc to 0
struct.pack_into("<Q", v2, 0x28, 0)  # e_shoff
struct.pack_into("<H", v2, 0x3c, 0)
struct.pack_into("<H", v2, 0x3e, 0)
st2 = ld9(bytes(v2))
print("shave2 (truncate to 0x28a9000) ld9 stream", hex(len(st2)), "fits", len(st2) <= PL)
if len(st2) <= PL:
    build("shave2", bytes(v2), st2)
PYEOF
run() {
  timeout 60 qemu-system-x86_64 -m 2048 -kernel "$2" \
    -append "console=ttyS0,115200 nokaslr loglevel=7" \
    -display none -serial "file:$W/$1.txt" -no-reboot >/dev/null 2>&1
  local c=$(stat -c%s "$W/$1.txt" 2>/dev/null || echo 0)
  local first=$(grep -m1 -E "Linux version|uncompression error|System halted|KP x86" "$W/$1.txt" 2>/dev/null | head -c 90)
  echo "$1 console=$c | $first"
}
for f in "$W"/shave*.bzImage; do [ -f "$f" ] && run "$(basename "$f" .bzImage)" "$f"; done
