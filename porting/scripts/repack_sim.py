#!/usr/bin/env python3
# Simulate the CURRENT write_x86_bzimage output for the patched ELF, and the
# PROPOSED fixed output, then qemu-boot both.
# Inputs: stock bzImage, patched ELF (from rtB-fit), compressor choice.
# Outputs to /root/qemu4work.
import struct, zlib, subprocess, os, sys, tempfile

stock_p = "/mnt/c/Users/user/Desktop/apatch/APATCH PORT/porting/build/boottest/wsl2-kernel.bzImage"
rtb_p = "/mnt/c/Users/user/Desktop/apatch/APATCH PORT/porting/build/boottest/rtB-fit.bzImage"
W = "/root/qemu4work"
os.makedirs(W, exist_ok=True)

s = bytearray(open(stock_p, "rb").read())
rtb = open(rtb_p, "rb").read()
ps = 0x42c4
pl_stock = struct.unpack("<I", s[0x24c:0x250])[0]   # 0xe978ae
do = zlib.decompressobj(47)
elf = do.decompress(rtb[ps:])
assert elf[:4] == b"\x7fELF"

tmp = tempfile.mkdtemp()
elfp = os.path.join(tmp, "v"); open(elfp, "wb").write(elf)

def compress(cmd):
    return subprocess.run(cmd + [elfp], capture_output=True, timeout=900).stdout

gz9 = compress(["gzip", "-9", "-n", "-c"])
ld12 = compress(["libdeflate-gzip", "-12", "-c"])
zop = compress(["zopfli", "--gzip", "-c", "--i", "1000"])
print(f"streams: gzip9={len(gz9):#x} ld12={len(ld12):#x} zopfli={len(zop):#x}  stock slot={pl_stock:#x} max_slot={len(s)-ps:#x}")

def elf_span(elf):
    phoff = struct.unpack("<Q", elf[0x20:0x28])[0]
    phnum = struct.unpack("<H", elf[0x38:0x3a])[0]
    phent = struct.unpack("<H", elf[0x36:0x38])[0]
    minp = None; maxend = 0
    for i in range(phnum):
        ph = elf[phoff + i*phent: phoff + (i+1)*phent]
        t = struct.unpack("<I", ph[0:4])[0]
        off, va, pa, fsz, msz = struct.unpack("<QQQQQ", ph[8:48])
        if t == 1:
            if minp is None or pa < minp: minp = pa
            if pa + msz > maxend: maxend = pa + msz
    return maxend - minp

delta = elf_span(elf)
init_new = delta + 0x1a000   # same relationship as stock
print(f"patched ELF delta={delta:#x} -> init_size={init_new:#x} (stock init_size=0x2a4a000)")

def build(name, stream, payload_len, init_size, tail_mode):
    # tail_mode: "verbatim" keep stock tail bytes; "zero" zero them
    v = bytearray(s)
    end = ps + payload_len
    if end > len(v):
        print(f"  {name}: payload_len {payload_len:#x} exceeds file, skip")
        return None
    v[ps:ps + len(stream)] = stream
    # zero pad up to payload_len
    if len(stream) < payload_len:
        v[ps + len(stream):end] = b"\0" * (payload_len - len(stream))
    if tail_mode == "zero":
        v[end:] = b"\0" * (len(v) - end)
    struct.pack_into("<I", v, 0x24c, payload_len)
    struct.pack_into("<I", v, 0x260, init_size)
    out = os.path.join(W, name + ".bzImage")
    open(out, "wb").write(bytes(v))
    print(f"  built {name}: payload_length={payload_len:#x} init_size={init_size:#x} tail={tail_mode} file={len(v):#x}")
    return out

# A) current behavior: ld12 stream padded to stock slot, header STOCK (broken)
build("cur_ld12", ld12, pl_stock, 0x2a4a000, "verbatim")
# B) fixed header + ld12 stream, payload_length=actual, tail verbatim
build("fix_ld12", ld12, len(ld12), init_new, "verbatim")
# C) fixed header + gzip9 stream: gzip9 is bigger than stock slot but fits max_slot
build("fix_gz9", gz9, len(gz9), init_new, "verbatim")
# D) fixed header + zopfli
build("fix_zop", zop, len(zop), init_new, "verbatim")
# E) control: stock untouched (sanity)
build("ctrl_stock", bytes(s[ps:ps+pl_stock]), pl_stock, 0x2a4a000, "verbatim")
