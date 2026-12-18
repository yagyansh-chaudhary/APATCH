#!/usr/bin/env bash
# Round 5: build variants with the STOCK payload stream but patched ELF header
# geometry changed only where needed. Specifically:
#  V1: stock file, but payload replaced by gzip9 of PATCHED elf, payload_length=
#      len(gz9) (grows into tail slack), tail after that zeroed, init_size stock.
#      file size stays 0xeaa400. (gzip9 = 0xea6244 <= max_slot 0xea613c? NO: 0xea6244 > 0xea613c!)
#      So gzip9 of patched elf does NOT fit. Use libdeflate -9 (0xe9da6d) — fits slot.
set -u
W=/root/qemu5work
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
streams = {}
for name, cmd in {
    "ld9": ["libdeflate-gzip", "-9", "-c"],
    "ld12": ["libdeflate-gzip", "-12", "-c"],
    "gz9": ["gzip", "-9", "-n", "-c"],
    "zop": ["zopfli", "--gzip", "-c", "--i", "1000"],
}.items():
    streams[name] = subprocess.run(cmd + [elfp], capture_output=True, timeout=900).stdout
    print(name, hex(len(streams[name])), "fits max_slot", len(streams[name]) <= len(s) - ps)

def elf_delta(e):
    phoff = struct.unpack("<Q", e[0x20:0x28])[0]
    phnum = struct.unpack("<H", e[0x38:0x3a])[0]
    phent = struct.unpack("<H", e[0x36:0x38])[0]
    minp = None; maxend = 0
    for i in range(phnum):
        ph = e[phoff + i*phent: phoff + (i+1)*phent]
        t = struct.unpack("<I", ph[0:4])[0]
        off, va, pa, fsz, msz = struct.unpack("<QQQQQ", ph[8:48])
        if t == 1:
            if minp is None or pa < minp: minp = pa
            if pa + msz > maxend: maxend = pa + msz
    return maxend - minp

delta = elf_delta(elf)
init_new = delta + 0x1a000
print("delta", hex(delta), "init_new", hex(init_new))

# V1: ld9 stream, payload_length=len, init_size=new, tail VERBATIM
for name in ("ld9", "ld12", "zop", "gz9"):
    st = streams[name]
    if len(st) > len(s) - ps:
        continue
    v = bytearray(s)
    v[ps:ps + len(st)] = st
    v[ps + len(st):] = b"\0" * (len(s) - ps - len(st))  # zero everything after stream (incl old tail)
    struct.pack_into("<I", v, 0x24c, len(st))
    struct.pack_into("<I", v, 0x260, init_new)
    open(f"{W}/{name}_tailzero.bzImage", "wb").write(bytes(v))
    print(f"built {name}_tailzero: plen={len(st):#x}")

# V2: same but tail VERBATIM (zero only up to old payload end)
for name in ("ld9", "ld12", "zop"):
    st = streams[name]
    if len(st) > pl:
        continue
    v = bytearray(s)
    v[ps:ps + len(st)] = st
    v[ps + len(st):ps + pl] = b"\0" * (pl - len(st))
    struct.pack_into("<I", v, 0x24c, len(st))
    struct.pack_into("<I", v, 0x260, init_new)
    open(f"{W}/{name}_tailkeep.bzImage", "wb").write(bytes(v))
    print(f"built {name}_tailkeep: plen={len(st):#x}")
PYEOF

run() {
  timeout 60 qemu-system-x86_64 -m 2048 -kernel "$2" \
    -append "console=ttyS0,115200 nokaslr loglevel=7" \
    -display none -serial "file:$W/$1.txt" -no-reboot >/dev/null 2>&1
  echo "$1 rc=$? console=$(stat -c%s "$W/$1.txt" 2>/dev/null)"
  head -3 "$W/$1.txt" 2>/dev/null
}
for v in ld9_tailzero ld12_tailzero zop_tailzero ld9_tailkeep ld12_tailkeep zop_tailkeep; do
  [ -f "$W/$v.bzImage" ] && run "$v" "$W/$v.bzImage"
done
