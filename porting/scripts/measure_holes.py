#!/usr/bin/env python3
# Measure zero-run holes in the x86_64 kernel's executable PT_LOAD segment,
# reading the vmlinux ELF straight out of the bzImage (gzip payload).
import struct, gzip

bz = "/mnt/c/Users/user/Desktop/APATCH PORT/porting/build/wsl-kernel.bzImage"
data = open(bz, "rb").read()

setup_sects = data[0x1f1] or 4
protected_start = (setup_sects + 1) * 512
payload_off, payload_len = struct.unpack_from("<I", data, 0x248)[0], struct.unpack_from("<I", data, 0x24c)[0]
elf = gzip.decompress(data[protected_start + payload_off : protected_start + payload_off + payload_len])
print(f"vmlinux ELF: 0x{len(elf):x} bytes")

ehdr = elf[:64]
assert ehdr[:4] == b"\x7fELF" and ehdr[4] == 2 and ehdr[5] == 1
phoff = struct.unpack_from("<Q", ehdr, 32)[0]
phentsize, phnum = struct.unpack_from("<H", ehdr, 54)[0], struct.unpack_from("<H", ehdr, 56)[0]
loads = []
for i in range(phnum):
    ph = elf[phoff + i*phentsize : phoff + (i+1)*phentsize]
    p_type, p_flags = struct.unpack_from("<I", ph, 0)[0], struct.unpack_from("<I", ph, 4)[0]
    p_offset, p_vaddr, p_paddr, p_filesz, p_memsz = struct.unpack_from("<QQQQQ", ph, 8)
    if p_type == 1:
        loads.append((p_offset, p_vaddr, p_paddr, p_filesz, p_memsz, p_flags))
        print(f"LOAD: file 0x{p_offset:x} vaddr 0x{p_vaddr:x} paddr 0x{p_paddr:x} filesz 0x{p_filesz:x} memsz 0x{p_memsz:x} flags {p_flags}")

phys_base = min(l[2] for l in loads)
flat = bytearray(open("/mnt/c/Users/user/Desktop/APATCH PORT/porting/build/wsl-kernel.flat", "rb").read())

for p_offset, p_vaddr, p_paddr, p_filesz, p_memsz, p_flags in loads:
    if not (p_flags & 1):
        continue
    seg = flat[p_paddr - phys_base : p_paddr - phys_base + p_filesz]
    runs = []
    run_start = None
    i = 0
    while i + 8 <= len(seg):
        if seg[i:i+8] == b"\x00" * 8:
            if run_start is None:
                run_start = i
            i += 8
        else:
            if run_start is not None:
                runs.append((run_start, i - run_start))
                run_start = None
            i += 8
    if run_start is not None:
        runs.append((run_start, len(seg) - run_start))
    runs.sort(key=lambda r: -r[1])
    print(f"\nX segment (phys 0x{p_paddr:x}): top zero runs (flat offsets):")
    for start, length in runs[:15]:
        print(f"  flat 0x{p_paddr - phys_base + start:x} + 0x{length:x} ({length/1024:.0f} KB)")
    total = sum(l for _, l in runs)
    print(f"total zero space: {total/1024:.0f} KB in {len(runs)} runs")
