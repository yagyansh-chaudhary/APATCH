#!/usr/bin/env python3
# Analyze stock bzImage: init_size formula, ZO symbols, payload_length exactness.
# Read-only; input path passed as argv. Run with python3 -I.
import struct, zlib, sys

p = sys.argv[1]
d = open(p, "rb").read()
setup_sects = d[0x1f1] or 4
prot = (setup_sects + 1) * 512
po, pl = struct.unpack("<II", d[0x248:0x250])
init_size = struct.unpack("<I", d[0x260:0x264])[0]
syssize = struct.unpack("<I", d[0x1f4:0x1f8])[0]
ps = prot + po
print(f"file={len(d):#x} prot={prot:#x} payload_offset={po:#x} payload_length={pl:#x}")
print(f"init_size={init_size:#x} syssize={syssize:#x} ({syssize*16:#x} bytes) payload_start={ps:#x}")
print(f"tail slack after payload = {len(d)-ps-pl:#x}")

do = zlib.decompressobj(47)
out = do.decompress(d[ps:])
stream_len = len(d) - ps - len(do.unused_data)
print(f"actual gzip stream len = {stream_len:#x}  payload_length == stream_len? {pl == stream_len}")
print(f"unused tail all zero? {set(do.unused_data) == {0}}  elf size = {len(out):#x}")

e_phoff = struct.unpack("<Q", out[0x20:0x28])[0]
e_phentsize = struct.unpack("<H", out[0x36:0x38])[0]
e_phnum = struct.unpack("<H", out[0x38:0x3a])[0]
segs = []
for i in range(e_phnum):
    ph = out[e_phoff + i * e_phentsize: e_phoff + (i + 1) * e_phentsize]
    p_type, p_flags = struct.unpack("<II", ph[0:8])
    p_offset, p_vaddr, p_paddr, p_filesz, p_memsz = struct.unpack("<QQQQQ", ph[8:48])
    if p_type == 1:
        segs.append((p_paddr, p_vaddr, p_filesz, p_memsz, p_flags, p_offset))
        print(f"PT_LOAD paddr={p_paddr:#x} vaddr={p_vaddr:#x} filesz={p_filesz:#x} memsz={p_memsz:#x} flags={p_flags} off={p_offset:#x}")

minp = min(s[0] for s in segs)
maxend_mem = max(s[0] + s[3] for s in segs)
maxend_file = max(s[0] + s[2] for s in segs)
maxv = max(s[1] + s[3] for s in segs)
minv = min(s[1] for s in segs)
print(f"minpaddr={minp:#x} max paddr+memsz={maxend_mem:#x} delta={maxend_mem-minp:#x}")
print(f"max paddr+filesz={maxend_file:#x} delta={maxend_file-minp:#x}")
print(f"virt: minv={minv:#x} maxv+memsz={maxv:#x} delta={maxv-minv:#x}")
print(f"init_size={init_size:#x}")
print(f"init_size - delta_mem = {init_size-(maxend_mem-minp):#x}")
print(f"init_size - delta_virt = {init_size-(maxv-minv):#x}")
# syssize check: (elf? no) syssize*16 vs piggy compressed size? build.c: sys_size = (sz+15+4)/16 where sz = compressed system file size
# the "system" here is arch/x86/boot/compressed/vmlinux.bin.gz (the ZO piggy), not the ELF.
# so syssize*16 ~ piggy size +4. Check: pl (payload_length) vs syssize*16
print(f"syssize*16={syssize*16:#x}  payload_length={pl:#x}  diff={syssize*16-pl:#x}")
# VO_INIT_SIZE = VO__end - VO__text of the *decompressed vmlinux* (the ELF). delta_virt should equal it.
