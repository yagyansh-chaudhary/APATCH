#!/usr/bin/env python3
# Determine the STOCK relationship between setup_header.init_size / syssize /
# payload_length and the actual payload geometry for known bzImages.
# Usage: python3 -I stock_geom.py <bzImage>...
import struct, sys, zlib

def u16(d,o): return struct.unpack("<H", d[o:o+2])[0]
def u32(d,o): return struct.unpack("<I", d[o:o+4])[0]
def u64(d,o): return struct.unpack("<Q", d[o:o+8])[0]

def align_up(x,a): return (x + a - 1) & ~(a - 1)

for p in sys.argv[1:]:
    d = open(p,"rb").read()
    setup_sects = d[0x1f1] or 4
    prot_start = (setup_sects+1)*512
    payload_off = u32(d,0x248); payload_len = u32(d,0x24c)
    init_size = u32(d,0x260); syssize = u32(d,0x1f4)
    kern_align = u32(d,0x230); pref_addr = u64(d,0x258)
    code32_start = u32(d,0x214)
    payload_start = prot_start + payload_off
    magic = d[payload_start:payload_start+4]
    print(f"== {p}")
    print(f"  file_size={len(d):#x} setup_sects={setup_sects} prot_start={prot_start:#x}")
    print(f"  payload_offset={payload_off:#x} payload_start={payload_start:#x} payload_length={payload_len:#x} magic={magic.hex()}")
    print(f"  code32_start={code32_start:#x} kernel_alignment={kern_align:#x} pref_address={pref_addr:#x}")
    print(f"  init_size={init_size:#x} syssize={syssize:#x} ({syssize*16:#x} bytes)")
    print(f"  syssize*16 + prot_start = {prot_start + syssize*16:#x}  (file={len(d):#x}, diff={len(d)-(prot_start+syssize*16):#x})")
    print(f"  payload_end = {payload_start+payload_len:#x}, tail slack after payload = {len(d)-(payload_start+payload_len):#x}")
    # decompress payload
    if magic[:2] == b"\x1f\x8b":
        co = zlib.decompressobj(15+16)
        elf = co.decompress(d[payload_start:payload_start+payload_len]) + co.flush()
        stream_len = payload_len - len(co.unused_data)
    elif magic == b"\x28\xb5\x2f\xfd":
        import subprocess, tempfile, os
        with tempfile.NamedTemporaryFile(delete=False) as f:
            f.write(d[payload_start:payload_start+payload_len]); tmp=f.name
        out = tmp + ".out"
        r = subprocess.run(["zstd","-d","-q","-c",tmp], stdout=open(out,"wb"))
        elf = open(out,"rb").read(); os.unlink(tmp); os.unlink(out)
        stream_len = payload_len  # zstd frame; find real end not needed here
    else:
        print("  unknown payload magic"); continue
    print(f"  stream_len={stream_len:#x} (payload_length={payload_len:#x}, pad={payload_len-stream_len:#x})")
    print(f"  elf_size={len(elf):#x}")
    # parse ELF64 phdrs -> flat span
    if elf[:4] == b"\x7fELF" and elf[4] == 2:
        e_phoff = u64(elf,0x20); e_phentsize = u16(elf,0x36); e_phnum = u16(elf,0x38)
        phys_base = None; phys_end = 0
        for i in range(e_phnum):
            ph = elf[e_phoff+i*e_phentsize : e_phoff+(i+1)*e_phentsize]
            p_type, p_flags = u32(ph,0), u32(ph,4)
            p_offset, p_vaddr, p_paddr, p_filesz, p_memsz = u64(ph,8), u64(ph,16), u64(ph,24), u64(ph,32), u64(ph,40)
            if p_type != 1 or not p_filesz: continue
            if phys_base is None or p_paddr < phys_base: phys_base = p_paddr
            span = max(p_memsz, p_filesz)
            if p_paddr + span > phys_end: phys_end = p_paddr + span
        flat = phys_end - phys_base
        print(f"  phys_base={phys_base:#x} phys_end={phys_end:#x} flat_span={flat:#x}")
        print(f"  init_size - flat_span = {init_size-flat:#x}")
        print(f"  init_size == ALIGN(flat_span, kernel_alignment)? {align_up(flat, kern_align) if kern_align else 'n/a':#x} (init_size={init_size:#x})")
        print(f"  init_size == ALIGN(elf_size, kernel_alignment)? {align_up(len(elf), kern_align) if kern_align else 'n/a':#x}")
        if kern_align:
            print(f"  ALIGN(flat,ka)={align_up(flat,kern_align):#x}  ALIGN(elf,ka)={align_up(len(elf),kern_align):#x}  ALIGN(flat+0x200000,ka)={align_up(flat+0x200000,kern_align):#x}  ALIGN(elf+0x200000,ka)={align_up(len(elf)+0x200000,kern_align):#x}")
            print(f"  ALIGN(flat, 0x1000)={align_up(flat,0x1000):#x}  ALIGN(elf,0x1000)={align_up(len(elf),0x1000):#x}  ALIGN(flat,2MB)={align_up(flat,0x200000):#x}  ALIGN(elf,2MB)={align_up(len(elf),0x200000):#x}")
        print(f"  ratio init_size/elf = {init_size/len(elf):.6f}, init_size/flat = {init_size/flat:.6f}")
