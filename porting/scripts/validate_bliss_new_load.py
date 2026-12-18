#!/usr/bin/env python3
"""Validate Bliss trailer-inserted PT_LOAD invariants without executing it."""
import struct
import sys
from pathlib import Path

EHDR = struct.Struct("<16sHHIQQQIHHHHHH")
PHDR = struct.Struct("<IIQQQQQQ")


def u32(data, offset):
    return struct.unpack_from("<I", data, offset)[0]


def main():
    if len(sys.argv) != 5:
        print(f"Usage: {sys.argv[0]} STOCK.bzImage PATCHED.bzImage STOCK.elf PATCHED.elf", file=sys.stderr)
        return 2
    stock_bz, patched_bz, stock_elf, patched_elf = [Path(p).read_bytes() for p in sys.argv[1:]]
    se = EHDR.unpack_from(stock_elf)
    pe = EHDR.unpack_from(patched_elf)
    assert len(stock_elf) == 0x30D05D8
    assert len(patched_elf) > len(stock_elf)
    assert se[1:5] == pe[1:5], "ELF type/machine/version/entry changed"
    assert se[5] == pe[5], "e_phoff changed"
    assert se[6] == pe[6], "e_shoff changed"
    assert se[7:10] == pe[7:10], "ELF flags/header/program-entry sizes changed"
    assert se[10] == 5 and pe[10] == 6
    assert se[11:] == pe[11:], "section-header metadata changed"

    phoff = se[5]
    phentsize = se[9]
    assert phentsize == PHDR.size == 56
    assert patched_elf[phoff:phoff + 5 * phentsize] == stock_elf[phoff:phoff + 5 * phentsize]
    p_type, p_flags, p_offset, p_vaddr, p_paddr, p_filesz, p_memsz, p_align = PHDR.unpack_from(
        patched_elf, phoff + 5 * phentsize)
    assert p_type == 1 and p_flags == 7
    assert p_filesz == p_memsz and p_filesz >= 0xAE8E8
    assert p_align == 0x200000
    assert p_offset == 0x302C000 and p_vaddr == 0xFFFFFFFF83E2C000 and p_paddr == 0x3E2C000
    assert p_offset % p_align == p_vaddr % p_align == p_paddr % p_align
    # parse_elf copies all legacy LOADs before this one. Its source must be
    # beyond every legacy destination (stock flat end = 0x2e2c000).
    assert p_offset >= 0x2E2C000
    assert p_paddr - 0x1000000 + p_filesz <= 0x3000000
    assert patched_elf[p_offset:p_offset + 4] == b"\xf3\x0f\x1e\xfa"
    trampoline = patched_elf[p_offset + p_filesz - 8:p_offset + p_filesz]
    assert trampoline[0] == 0x50 and trampoline[1] == 0xE8 and trampoline[6:] == b"\x58\xc3"

    shoff = se[6]
    shentsize = se[11]
    shnum = se[12]
    trailer_start = shoff + shentsize * shnum
    assert shoff == 0x2F671B8 and trailer_start == 0x2F67BB8
    insertion = len(patched_elf) - len(stock_elf)
    assert insertion > 0
    assert trailer_start + insertion == p_offset + p_filesz
    assert stock_elf[shoff:trailer_start] == patched_elf[shoff:trailer_start], "section table changed"
    assert stock_elf[trailer_start:] == patched_elf[trailer_start + insertion:], "relocation trailer changed"
    assert not any(patched_elf[trailer_start:p_offset]), "inserted alignment prefix is not zero"

    # The common prefix has only e_phnum, the added PHDR, and start_kernel hook.
    allowed = [(0x38, 0x3A),
               (phoff + 5 * phentsize, phoff + 6 * phentsize),
               (0x2ADBAB0, 0x2ADBAB0 + 5)]
    for pos in range(trailer_start):
        a, b = stock_elf[pos], patched_elf[pos]
        if a != b and not any(start <= pos < end for start, end in allowed):
            raise AssertionError(f"unexpected ELF change at 0x{pos:x}: {a:02x}->{b:02x}")
    assert patched_elf[0x2ADBAB0] == 0xE8

    # Model the actual decompressor's ordered memmove loop, including source
    # overwrites. The new payload and shifted relocation trailer must survive.
    simulated = bytearray(patched_elf)
    for index in range(6):
        ph = PHDR.unpack_from(patched_elf, phoff + index * phentsize)
        if ph[0] != 1:
            continue
        src_off, dest_off, filesz = ph[2], ph[4] - 0x1000000, ph[5]
        segment = bytes(simulated[src_off:src_off + filesz])
        simulated[dest_off:dest_off + filesz] = segment
    payload_flat = p_paddr - 0x1000000
    assert simulated[payload_flat:payload_flat + p_filesz] == patched_elf[p_offset:p_offset + p_filesz]
    assert simulated[trailer_start + insertion:] == stock_elf[trailer_start:]

    assert len(stock_bz) == len(patched_bz) == 0x11E0400
    stock_payload_start = ((stock_bz[0x1F1] or 4) + 1) * 512 + u32(stock_bz, 0x248)
    stock_payload_length = u32(stock_bz, 0x24C)
    patched_payload_length = u32(patched_bz, 0x24C)
    assert patched_payload_length <= stock_payload_length
    suffix = stock_payload_start + stock_payload_length
    linked = 0x11DDFB0
    assert stock_bz[suffix:linked] == patched_bz[suffix:linked]
    assert stock_bz[linked + 8:] == patched_bz[linked + 8:]
    assert u32(patched_bz, linked) == patched_payload_length
    assert u32(patched_bz, linked + 4) == len(patched_elf)
    assert u32(patched_bz, 0x260) == 0x3400000

    print("PASS: original five PHDRs unchanged")
    print("PASS: new source is beyond every legacy destination")
    print("PASS: section table and shifted KASLR relocation trailer byte-identical")
    print("PASS: new aligned last PT_LOAD and trampoline layout")
    print("PASS: common ELF prefix differs only at e_phnum/new PHDR/start_kernel")
    print("PASS: decompressor copy-order simulation preserves payload and trailer")
    print("PASS: protected-mode suffix preserved except linked I/O lengths")
    print(f"new_load_filesz=0x{p_filesz:x}")
    print(f"insertion=0x{insertion:x} new_output_len=0x{len(patched_elf):x}")
    print(f"compressed_stream=0x{patched_payload_length:x} slot=0x{stock_payload_length:x}")
    print(f"init_size=0x{u32(patched_bz, 0x260):x}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
