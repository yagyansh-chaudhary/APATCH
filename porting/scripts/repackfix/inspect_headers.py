#!/usr/bin/env python3
# Inspect setup_header geometry of stock bzImages: payload_offset/length,
# init_size, syssize, kernel_alignment vs actual gzip stream length and
# decompressed ELF size.  Usage: python3 -I inspect_headers.py <bzImage>...
import struct, sys, zlib

def u16(d,o): return struct.unpack("<H", d[o:o+2])[0]
def u32(d,o): return struct.unpack("<I", d[o:o+4])[0]
def u64(d,o): return struct.unpack("<Q", d[o:o+8])[0]

for p in sys.argv[1:]:
    d = open(p,"rb").read()
    setup_sects = d[0x1f1] or 4
    prot_start = (setup_sects+1)*512
    payload_off = u32(d,0x248)
    payload_len = u32(d,0x24c)
    init_size = u32(d,0x260)
    syssize = u32(d,0x1f4)
    kern_align = u32(d,0x226)
    pref_addr = u64(d,0x238)
    payload_start = prot_start + payload_off
    magic = d[payload_start:payload_start+4].hex()
    # actual gzip stream length: decompress with raw inflate and count consumed
    stream_len = None
    elf_size = None
    if magic.startswith("1f8b"):
        co = zlib.decompressobj(15+16)
        out = co.decompress(d[payload_start:payload_start+payload_len])
        out += co.flush()
        elf_size = len(out)
        stream_len = payload_len - len(co.unused_data)
    print(f"== {p}")
    print(f"  file_size        = {len(d):#x} ({len(d)})")
    print(f"  setup_sects      = {setup_sects}  prot_start={prot_start:#x}")
    print(f"  payload_offset   = {payload_off:#x}  payload_start={payload_start:#x}")
    print(f"  payload_length   = {payload_len:#x}")
    print(f"  payload magic    = {magic}")
    if stream_len is not None:
        print(f"  actual stream len= {stream_len:#x}  (payload_length - stream = {payload_len-stream_len:#x})")
        print(f"  decompressed ELF = {elf_size:#x} ({elf_size})")
        print(f"  init_size        = {init_size:#x}  (init_size - elf = {init_size-elf_size:#x} = {(init_size-elf_size)/0x1000:.3f} KiB)")
        print(f"  init_size elf+2MB aligned? {((elf_size+0x200000+0xfff)&~0xfff):#x}")
        print(f"  init_size ALIGN(elf,2MB)? {((elf_size+0x1fffff)&~0x1fffff):#x}")
        print(f"  kernel_alignment = {kern_align:#x}  pref_address={pref_addr:#x}")
        print(f"  syssize          = {syssize:#x} paragraphs = {syssize*16:#x} bytes")
        print(f"  setup_end..file  = {len(d)-prot_start:#x}; syssize*16 vs that: {syssize*16:#x} vs {len(d)-prot_start:#x} (diff {len(d)-prot_start-syssize*16:#x})")
        print(f"  prot_start+syssize*16 = {prot_start+syssize*16:#x} vs file {len(d):#x}")
        print(f"  payload_end(file) = {payload_start+payload_len:#x}; tail slack = {len(d)-(payload_start+payload_len):#x}")
        # what would syssize be for payload covering to EOF?
        print(f"  syssize if payload covers to EOF: {(len(d)-prot_start+15)//16:#x}")
