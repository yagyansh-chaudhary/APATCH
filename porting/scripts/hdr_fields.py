#!/usr/bin/env python3
# Dump all setup header fields for stock vs rtB-fit to find ANY difference beyond
# payload stream + payload_length/init_size/syssize.
import struct, sys

def dump(p, label):
    d = open(p, "rb").read()
    print(f"== {label} ({len(d):#x})")
    # setup header spans 0x1f1..0x290ish; print fields of interest
    fields = {
        0x1f1: ("setup_sects", "B"), 0x1f4: ("syssize", "I"),
        0x1fe: ("boot_flag", "H"), 0x202: ("hdr_magic", "4s"),
        0x206: ("version", "H"), 0x214: ("type_of_loader", "B"),
        0x226: ("kernel_alignment", "I"), 0x230: ("cmdline_size", "I"),
        0x238: ("pref_address", "Q"), 0x240: ("handover_offset", "I"),
        0x248: ("payload_offset", "I"), 0x24c: ("payload_length", "I"),
        0x250: ("setup_data", "Q"), 0x258: ("pref_address?", "Q"),
        0x260: ("init_size", "I"), 0x264: ("handover? ", "I"),
        0x268: ("kernel_info_offset", "I"), 0x270: ("payload?", "I"),
    }
    for off, (name, fmt) in fields.items():
        if fmt == "B": v = d[off]
        elif fmt == "H": v = struct.unpack("<H", d[off:off+2])[0]
        elif fmt == "I": v = struct.unpack("<I", d[off:off+4])[0]
        elif fmt == "Q": v = struct.unpack("<Q", d[off:off+8])[0]
        else: v = d[off:off+4]
        print(f"  {off:#x} {name:20s} = {v if isinstance(v,int) else v.hex()} ({v:#x})" if isinstance(v,int) else f"  {off:#x} {name:20s} = {v}")
    # compare region 0..0x290 byte by byte between the two files is done by caller

stock = sys.argv[1]; rtb = sys.argv[2]
dump(stock, "stock")
dump(rtb, "rtB-fit")
a = open(stock, "rb").read(); b = open(rtb, "rb").read()
print("== header diffs in [0, 0x42c4):")
n = 0
for i in range(0, 0x42c4):
    if a[i] != b[i]:
        if n < 40: print(f"  {i:#x}: stock={a[i]:#x} rtb={b[i]:#x}")
        n += 1
print(f"  total diff bytes in header region: {n}")
print("== tail diffs in [0xe9bb72, end):")
m = 0
for i in range(0xe9bb72, len(a)):
    if a[i] != b[i]:
        if m < 20: print(f"  {i:#x}: stock={a[i]:#x} rtb={b[i]:#x}")
        m += 1
print(f"  total tail diff bytes: {m}")
