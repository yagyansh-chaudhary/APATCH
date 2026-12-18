#!/usr/bin/env python3
# Determine what the tail is used for. Check header fields pointing into tail:
#  - kernel_info_offset (0x268) = 0xea4700 -> inside tail [0xe9bb72, 0xeaa400)
#  - handover/pecoff: PE header at file 0x40 (in setup). The PE section headers
#    may describe the tail as a section (e.g. .setup or the EFI image).
# Parse the PE/COFF at 0x40: sections, and see which cover the tail range.
import struct, sys
p = sys.argv[1]
d = open(p, "rb").read()
pe = struct.unpack("<I", d[0x3c:0x40])[0]
assert d[pe:pe+4] == b"PE\0\0", d[pe:pe+4]
coff = pe + 4
machine, nsec, tds, psym, nsym, optsz, chars = struct.unpack("<HHIIIHH", d[coff:coff+20])
print(f"PE at {pe:#x} machine={machine:#x} nsec={nsec} optsz={optsz:#x}")
opt = coff + 20
magic = struct.unpack("<H", d[opt:opt+2])[0]
print("opt magic", hex(magic))  # 0x20b = PE32+
if magic == 0x20b:
    image_base = struct.unpack("<Q", d[opt+24:opt+32])[0]
    sect_align = struct.unpack("<I", d[opt+32:opt+36])[0]
    file_align = struct.unpack("<I", d[opt+36:opt+40])[0]
    size_image = struct.unpack("<I", d[opt+56:opt+60])[0]
    size_headers = struct.unpack("<I", d[opt+60:opt+64])[0]
    print(f"image_base={image_base:#x} sect_align={sect_align:#x} file_align={file_align:#x} size_image={size_image:#x} size_headers={size_headers:#x}")
else:
    image_base = struct.unpack("<I", d[opt+28:opt+32])[0]
    sect_align = struct.unpack("<I", d[opt+32:opt+36])[0]
    file_align = struct.unpack("<I", d[opt+36:opt+40])[0]
    size_image = struct.unpack("<I", d[opt+56:opt+60])[0]
    size_headers = struct.unpack("<I", d[opt+60:opt+64])[0]
    print(f"image_base={image_base:#x} sect_align={sect_align:#x} file_align={file_align:#x} size_image={size_image:#x} size_headers={size_headers:#x}")
sec = opt + optsz
for i in range(nsec):
    s = d[sec + i*40: sec + (i+1)*40]
    name = s[:8].rstrip(b"\0").decode(errors="replace")
    vsize, vaddr, rsize, raddr = struct.unpack("<IIII", s[8:24])
    print(f"  sec {name:10s} vaddr={vaddr:#x} vsize={vsize:#x} rawaddr={raddr:#x} rawsize={rsize:#x} -> file range [{raddr:#x},{raddr+rsize:#x})")
# header fields
for off, name in ((0x248, "payload_offset"), (0x24c, "payload_length"), (0x260, "init_size"), (0x264, "handover_offset"), (0x268, "kernel_info_offset")):
    print(f"hdr {off:#x} {name} = {struct.unpack('<I', d[off:off+4])[0]:#x}")
print("file size", hex(len(d)))
print("tail range", hex(0x42c4 + struct.unpack('<I', d[0x24c:0x250])[0]), "..", hex(len(d)))
