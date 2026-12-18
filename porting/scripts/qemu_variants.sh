#!/usr/bin/env bash
# qemu variants to isolate the rtB-fit boot failure.
# (1) rtB-fit header-fixed only: payload_length=0xe29946 (actual stream), init_size
#     derived from the patched ELF (max paddr+memsz - minpaddr + brk?), file size same.
# (2) stock with libdeflate stream: take stock, decompress, recompress with
#     libdeflate-gzip -12, place at payload, payload_length=actual, init_size stock,
#     pad rest zeros. If this fails in qemu while stock boots -> stream issue.
# (3) stock with zlib -9 stream, same header fix -> control.
set -u
BT="/mnt/c/Users/user/Desktop/apatch/APATCH PORT/porting/build/boottest"
W=/root/qemu3work
mkdir -p "$W"
python3 -I - "$BT/wsl2-kernel.bzImage" "$BT/rtB-fit.bzImage" "$W" <<'PYEOF'
import struct, zlib, subprocess, os, sys, tempfile
stock_p, rtb_p, W = sys.argv[1], sys.argv[2], sys.argv[3]

def hdr(d):
    sects = d[0x1f1] or 4
    prot = (sects + 1) * 512
    po, pl = struct.unpack("<II", d[0x248:0x250])
    return prot, po, pl

def get_elf(d):
    prot, po, pl = hdr(d)
    ps = prot + po
    do = zlib.decompressobj(47)
    elf = do.decompress(d[ps:])
    stream_len = len(d) - ps - len(do.unused_data)
    return prot, po, ps, pl, stream_len, elf

def elf_init_size(elf):
    # VO_INIT_SIZE = VO__end - VO__text; approx = max(paddr+memsz)-minpaddr + brk?
    # We'll compute delta of paddr+memsz; stock init_size was delta+0x1a000, but
    # for the header fix experiment we only need the decompressor's relocation
    # target; use delta + 0x1a000 to mimic stock offset, or simply max end.
    phoff = struct.unpack("<Q", elf[0x20:0x28])[0]
    phnum = struct.unpack("<H", elf[0x38:0x3a])[0]
    phent = struct.unpack("<H", elf[0x36:0x38])[0]
    minp = None; maxend = 0
    for i in range(phnum):
        ph = elf[phoff + i * phent: phoff + (i + 1) * phent]
        t = struct.unpack("<I", ph[0:4])[0]
        off, va, pa, fsz, msz = struct.unpack("<QQQQQ", ph[8:48])
        if t == 1:
            if minp is None or pa < minp: minp = pa
            if pa + msz > maxend: maxend = pa + msz
    return maxend - minp, minp, maxend

# --- variant 1: rtB header-fixed (libdeflate stream, actual length) ---
d = bytearray(open(rtb_p, "rb").read())
prot, po, ps, pl, stream_len, elf = get_elf(bytes(d))
delta, minp, maxend = elf_init_size(elf)
init = delta + 0x1a000  # match stock relationship
struct.pack_into("<I", d, 0x24c, stream_len)   # payload_length = actual
struct.pack_into("<I", d, 0x260, init)          # init_size
open(f"{W}/rtB_hdrfix.bzImage", "wb").write(bytes(d))
print(f"rtB_hdrfix: payload_length={stream_len:#x} init_size={init:#x} (delta={delta:#x})")

# --- variant 2: stock recompressed with libdeflate-gzip -12 ---
s = bytearray(open(stock_p, "rb").read())
prot, po, ps, pl, stream_len, elf = get_elf(bytes(s))
tmp = tempfile.mkdtemp()
elfp = os.path.join(tmp, "v"); open(elfp, "wb").write(elf)
ld = subprocess.run(["libdeflate-gzip", "-12", "-c", elfp], capture_output=True).stdout
gz = subprocess.run(["gzip", "-9", "-n", "-c", elfp], capture_output=True).stdout
print(f"stock elf: libdeflate={len(ld):#x} gzip9={len(gz):#x} stock={pl:#x} max_slot={len(s)-ps:#x}")
delta, minp, maxend = elf_init_size(elf)
init = delta + 0x1a000
for name, stream in (("ld12", ld), ("gz9", gz)):
    if len(stream) > len(s) - ps:
        print(f"  {name} stream too big for max_slot, skip")
        continue
    v = bytearray(s)
    v[ps:ps + len(stream)] = stream
    v[ps + len(stream):] = b"\0" * (len(s) - ps - len(stream))  # zero the tail
    struct.pack_into("<I", v, 0x24c, len(stream))
    struct.pack_into("<I", v, 0x260, init)
    open(f"{W}/stock_{name}.bzImage", "wb").write(bytes(v))
    print(f"stock_{name}: payload_length={len(stream):#x} init_size={init:#x}")
PYEOF

run() { # name kernel
  timeout 60 qemu-system-x86_64 -m 2048 -kernel "$2" \
    -append "console=ttyS0,115200 nokaslr loglevel=7" \
    -display none -serial "file:$W/$1.txt" -no-reboot >/dev/null 2>&1
  echo "$1 rc=$? console=$(stat -c%s "$W/$1.txt" 2>/dev/null)"
  head -4 "$W/$1.txt" 2>/dev/null
}

run stock_ctrl "$BT/wsl2-kernel.bzImage"
run rtB_hdrfix "$W/rtB_hdrfix.bzImage"
[ -f "$W/stock_ld12.bzImage" ] && run stock_ld12 "$W/stock_ld12.bzImage"
[ -f "$W/stock_gz9.bzImage" ] && run stock_gz9 "$W/stock_gz9.bzImage"
