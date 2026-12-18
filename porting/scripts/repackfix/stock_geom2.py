#!/usr/bin/env python3
# More stock-geometry analysis: what exactly is init_size on distro bzImages?
# Usage: python3 -I stock_geom2.py <bzImage>...   (needs zstd binary for zstd payloads)
import struct, sys, zlib, subprocess, tempfile, os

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
    kern_align = u32(d,0x230)
    payload_start = prot_start + payload_off
    magic = d[payload_start:payload_start+4]
    print(f"== {p}")
    print(f"  file={len(d):#x} prot_start={prot_start:#x} payload_start={payload_start:#x} payload_length={payload_len:#x} magic={magic.hex()} init_size={init_size:#x} syssize={syssize:#x} ka={kern_align:#x}")
    if magic[:2] == b"\x1f\x8b":
        co = zlib.decompressobj(15+16)
        elf = co.decompress(d[payload_start:payload_start+payload_len]) + co.flush()
        stream_len = payload_len - len(co.unused_data)
    elif magic == b"\x28\xb5\x2f\xfd":
        ti = tempfile.mktemp(); to = tempfile.mktemp()
        open(ti,"wb").write(d[payload_start:payload_start+payload_len])
        subprocess.run(["zstd","-d","-q","-f","-c",ti], stdout=open(to,"wb"))
        elf = open(to,"rb").read(); os.unlink(ti); os.unlink(to)
        stream_len = payload_len
    else:
        print("  unknown magic"); continue
    print(f"  stream_len={stream_len:#x} pad={payload_len-stream_len:#x} elf_size={len(elf):#x}")
    is64 = elf[4] == 2
    if is64:
        e_phoff = u64(elf,0x20); e_phentsize = u16(elf,0x36); e_phnum = u16(elf,0x38)
        P = lambda ph,o: u64(ph,o)
        offs = dict(type=0, offset=8, vaddr=16, paddr=24, filesz=32, memsz=40)
    else:
        e_phoff = u32(elf,0x1c); e_phentsize = u16(elf,0x2a); e_phnum = u16(elf,0x2c)
        P = lambda ph,o: u32(ph,o)
        offs = dict(type=0, offset=4, vaddr=8, paddr=12, filesz=16, memsz=20)
    phys_base = None; phys_end = 0
    for i in range(e_phnum):
        ph = elf[e_phoff+i*e_phentsize : e_phoff+(i+1)*e_phentsize]
        if P(ph,offs["type"]) != 1 or not P(ph,offs["filesz"]): continue
        if P(ph,offs["paddr"]) == 0 and P(ph,offs["vaddr"]) >= 0xffffffff80000000:
            pass  # normal for 64-bit kernel
        p_paddr = P(ph,offs["paddr"]); span = max(P(ph,offs["memsz"]), P(ph,offs["filesz"]))
        if phys_base is None or p_paddr < phys_base: phys_base = p_paddr
        if p_paddr + span > phys_end: phys_end = p_paddr + span
    if phys_base is None:
        # fall back: use max vaddr-based estimate: flat = max(paddr+span) - min paddr over PT_LOAD, else elf size
        print("  no PT_LOAD with paddr; skipping flat")
        flat = len(elf)
    else:
        flat = phys_end - phys_base
    print(f"  phys_base={phys_base if phys_base is not None else -1:#x} flat_span={flat:#x}")
    print(f"  init_size={init_size:#x}  flat={flat:#x}  diff={init_size-flat:#x} ({(init_size-flat)/0x1000:.1f} KiB)")
    for a in (0x1000, 0x10000, 0x200000, kern_align if kern_align else 0x200000):
        print(f"    ALIGN(flat,{a:#x}) = {align_up(flat,a):#x}   ALIGN(elf,{a:#x}) = {align_up(len(elf),a):#x}")
    # candidate formulas
    cands = {
      "ALIGN(flat+0x200000, ka)": align_up(flat+0x200000, kern_align or 0x200000),
      "ALIGN(elf+0x200000, ka)": align_up(len(elf)+0x200000, kern_align or 0x200000),
      "ALIGN(flat+0x100000, ka)": align_up(flat+0x100000, kern_align or 0x200000),
      "flat + 0x1a000?": flat + 0x1a000,
      "ALIGN(flat+slack, 0x1000) with slack=init_size-flat": flat + (init_size - flat),
    }
    for k,v in cands.items():
        mark = "  <== MATCHES" if v == init_size else ""
        print(f"    cand {k:45s} = {v:#x}{mark}")
    print(f"  syssize*16+prot_start={prot_start+syssize*16:#x} file={len(d):#x} diff={len(d)-(prot_start+syssize*16):#x}")
    print(f"  payload_end={payload_start+payload_len:#x} tail={len(d)-(payload_start+payload_len):#x}")
    # syssize vs payload: does syssize cover setup..EOF?
    print(f"  (file-prot_start)/16 = {(len(d)-prot_start+15)//16:#x} vs syssize={syssize:#x}")
