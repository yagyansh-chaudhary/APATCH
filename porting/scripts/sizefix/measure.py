#!/usr/bin/env python3 -I
import struct, sys, zlib

def le16(b,o): return struct.unpack_from("<H", b, o)[0]
def le32(b,o): return struct.unpack_from("<I", b, o)[0]

def measure(path):
    bz = open(path, "rb").read()
    n = len(bz)
    setup_sects = bz[0x1f1] or 4
    protected_start = (setup_sects + 1) * 512
    payload_off = le16(bz, 0x248)
    payload_len = le32(bz, 0x24c)
    syssize = le32(bz, 0x1f4)
    init_size = le32(bz, 0x260)
    payload_start = protected_start + payload_off
    payload_end = payload_start + payload_len
    d = zlib.decompressobj(16 + zlib.MAX_WBITS)
    elf = d.decompress(bz[payload_start:payload_end])
    elf += d.flush()
    unused = len(d.unused_data)
    print(f"== {path}")
    print(f"  file_size        = {n} (0x{n:x})")
    print(f"  setup_sects      = {setup_sects}, protected_start = 0x{protected_start:x}")
    print(f"  payload_offset   = 0x{payload_off:x}  payload_start = 0x{payload_start:x}")
    print(f"  payload_length   = {payload_len} (0x{payload_len:x})  payload_end = 0x{payload_end:x}")
    print(f"  tail slack       = file - payload_end = {n - payload_end} (0x{n-payload_end:x})")
    print(f"  gzip unused_data inside slot = {unused}")
    print(f"  syssize(0x1f4)   = {syssize} (0x{syssize:x}) -> prot bytes 0x{syssize*16:x}; protected_start+ = 0x{protected_start + syssize*16:x}")
    print(f"  init_size(0x260) = {init_size} (0x{init_size:x})")
    print(f"  kernel_info_offset(0x268) = 0x{le32(bz,0x268):x}")
    print(f"  elf (decompressed) = {len(elf)} (0x{len(elf):x})")
    print(f"  magic @0x1fe = {bz[0x1fe]:02x}{bz[0x1ff]:02x}, HdrS @0x202 = {bz[0x202:0x206]}")
    print(f"  last 4 bytes    = {bz[-4:].hex()}")
    if elf[:4] == b"\x7fELF":
        phoff = struct.unpack_from("<Q", elf, 0x20)[0]
        phentsize = struct.unpack_from("<H", elf, 0x36)[0]
        phnum = struct.unpack_from("<H", elf, 0x38)[0]
        segs = []
        for i in range(phnum):
            o = phoff + i*phentsize
            p_type, p_flags = struct.unpack_from("<II", elf, o)
            p_offset, p_vaddr, p_paddr, p_filesz, p_memsz = struct.unpack_from("<QQQQQ", elf, o+8)
            if p_type == 1:
                segs.append((p_flags, p_offset, p_vaddr, p_paddr, p_filesz, p_memsz))
        phys_base = min(s[3] for s in segs)
        flat_end = max(s[3]+s[5] for s in segs)
        print(f"  ELF: phnum={phnum} phys_base=0x{phys_base:x} flat_size=0x{flat_end-phys_base:x}")
        for s in segs:
            print(f"    PT_LOAD flags={s[0]:x} off=0x{s[1]:x} vaddr=0x{s[2]:x} paddr=0x{s[3]:x} filesz=0x{s[4]:x} memsz=0x{s[5]:x}")
    return bz, elf, payload_start, payload_len

if __name__ == "__main__":
    for p in sys.argv[1:]:
        measure(p)
        print()
