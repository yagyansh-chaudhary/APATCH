#!/usr/bin/env python3
# Probe rtB-fit.bzImage: header fields, actual stream len, what compressor, tail.
import struct, zlib, sys

p = sys.argv[1]
d = open(p, "rb").read()
setup_sects = d[0x1f1] or 4
prot = (setup_sects + 1) * 512
po, pl = struct.unpack("<II", d[0x248:0x250])
init_size = struct.unpack("<I", d[0x260:0x264])[0]
syssize = struct.unpack("<I", d[0x1f4:0x1f8])[0]
ps = prot + po
print(f"file={len(d):#x} prot={prot:#x} payload_offset={po:#x} payload_length={pl:#x} init_size={init_size:#x} syssize={syssize:#x}")
print(f"payload_start={ps:#x} payload magic: {d[ps:ps+10].hex()}  (gzip hdr: XFL={d[ps+8]:#x} OS={d[ps+9]:#x})")
do = zlib.decompressobj(47)
out = do.decompress(d[ps:])
stream_len = len(d) - ps - len(do.unused_data)
print(f"actual gzip stream len = {stream_len:#x}  payload_length - stream_len = {pl - stream_len:#x}")
print(f"unused tail len={len(do.unused_data):#x} all zero? {set(do.unused_data) == {0}}")
print(f"decompressed elf size={len(out):#x} magic={out[:4]}")
# stock for comparison
s = open(sys.argv[2], "rb").read()
print(f"stock payload magic: {s[ps:ps+10].hex()} (XFL={s[ps+8]:#x} OS={s[ps+9]:#x})")
# compare deflate stream bytes rtB vs stock at same offset
n = min(stream_len, 0xe978ae)
diff = next((i for i in range(10, n) if d[ps+i] != s[ps+i]), None)
print(f"first deflate byte diff vs stock at payload+{diff:#x}" if diff else "stream identical to stock")
# check the elf diff regions count
e_phoff = struct.unpack("<Q", out[0x20:0x28])[0]
print("rtB elf phnum:", struct.unpack("<H", out[0x38:0x3a])[0])
for i in range(struct.unpack("<H", out[0x38:0x3a])[0]):
    ph = out[e_phoff + i * 56: e_phoff + (i + 1) * 56]
    p_type, p_flags = struct.unpack("<II", ph[0:8])
    p_offset, p_vaddr, p_paddr, p_filesz, p_memsz = struct.unpack("<QQQQQ", ph[8:48])
    if p_type == 1:
        print(f"  PT_LOAD paddr={p_paddr:#x} filesz={p_filesz:#x} memsz={p_memsz:#x} flags={p_flags}")
