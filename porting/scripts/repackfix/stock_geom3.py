#!/usr/bin/env python3
# Full phdr dump (paddr may be 0 for the first PT_LOAD; use vaddr-paddr delta).
# Usage: python3 -I stock_geom3.py <bzImage>...
import struct, sys, zlib, subprocess, tempfile, os
def u16(d,o): return struct.unpack("<H", d[o:o+2])[0]
def u32(d,o): return struct.unpack("<I", d[o:o+4])[0]
def u64(d,o): return struct.unpack("<Q", d[o:o+8])[0]
def align_up(x,a): return (x+a-1)&~(a-1) if a else x
for p in sys.argv[1:]:
    d = open(p,"rb").read()
    setup_sects = d[0x1f1] or 4
    prot_start = (setup_sects+1)*512
    payload_off = u32(d,0x248); payload_len = u32(d,0x24c)
    init_size = u32(d,0x260); syssize = u32(d,0x1f4); ka = u32(d,0x230)
    payload_start = prot_start + payload_off
    magic = d[payload_start:payload_start+4]
    print(f"== {p}  file={len(d):#x} prot={prot_start:#x} plen={payload_len:#x} init_size={init_size:#x} syssize={syssize:#x} ka={ka:#x}")
    if magic[:2] == b"\x1f\x8b":
        co = zlib.decompressobj(15+16)
        elf = co.decompress(d[payload_start:payload_start+payload_len]) + co.flush()
        sys.stderr.write("gzip ok %x\n" % len(elf))
    elif magic == b"\x28\xb5\x2f\xfd":
        ti = tempfile.mktemp(); to = tempfile.mktemp()
        open(ti,"wb").write(d[payload_start:payload_start+payload_len])
        subprocess.run(["zstd","-d","-q","-f","-c",ti], stdout=open(to,"wb"))
        elf = open(to,"rb").read(); os.unlink(ti); os.unlink(to)
    else:
        sys.stderr.write("unknown magic %s\n" % magic.hex()); continue
    is64 = elf[4]==2
    if is64:
        e_phoff=u64(elf,0x20); e_phentsize=u16(elf,0x36); e_phnum=u16(elf,0x38)
        def P(ph,o,n): return struct.unpack('<Q', ph[o:o+8])[0]
        T,V,PA,FS,MS,SZ = 0,16,24,32,40,56
    else:
        e_phoff=u32(elf,0x1c); e_phentsize=u16(elf,0x2a); e_phnum=u16(elf,0x2c)
        def P(ph,o,n): return struct.unpack('<I', ph[o:o+4])[0]
        T,V,PA,FS,MS, SZ = 0,8,12,16,20,32
    loads=[]
    for i in range(e_phnum):
        ph = elf[e_phoff+i*e_phentsize:e_phoff+(i+1)*e_phentsize]
        t = struct.unpack('<I', ph[0:4])[0]
        fs = P(ph,FS,8); ms = P(ph,MS,8); pa = P(ph,PA,8); va = P(ph,V,8)
        if t != 1 or not fs: continue
        loads.append((pa, va, fs, ms))
        print(f"  PT_LOAD paddr={pa:#x} vaddr={va:#x} filesz={fs:#x} memsz={ms:#x}")
    if loads:
        base = min(l[0] for l in loads)
        end = max(l[0]+max(l[2],l[3]) for l in loads)
        flat = end-base
        print(f"  phys_base={base:#x} end={end:#x} flat={flat:#x} elf={len(elf):#x}")
        print(f"  init_size-flat={init_size-flat:#x}  init_size-elf={init_size-len(elf):#x}")
        for a in (0x1000, ka):
            print(f"    ALIGN(flat,{a:#x})={align_up(flat,a):#x} ALIGN(elf,{a:#x})={align_up(len(elf),a):#x}")
        print(f"    ALIGN(flat,ka)+? : init_size-ALIGN(flat,ka) = {init_size-align_up(flat,ka):#x}")
        print(f"    init_size == ALIGN(flat+0x200000, 0x1000)? {align_up(flat+0x200000,0x1000):#x}")
        print(f"    init_size == ALIGN(elf+0x200000, 0x1000)? {align_up(len(elf)+0x200000,0x1000):#x}")
        print(f"    init_size == flat + ALIGN(0x200000?) diff flat->init {init_size-flat:#x}")
