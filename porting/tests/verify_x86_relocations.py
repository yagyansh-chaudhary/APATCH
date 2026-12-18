#!/usr/bin/env python3
"""Verify the x86_64 static-PIE relocation range and exported symbol records.

Usage: python -I verify_x86_relocations.py kpimg-x86.elf kpimg-x86
No third-party packages are required.
"""

import struct
import sys
from pathlib import Path

SHT_RELA = 4
SHT_SYMTAB = 2
R_X86_64_RELATIVE = 8
RELA_SIZE = 24
RUNTIME_BASE = 0xFFFFFFFF81000000


def fail(message):
    raise SystemExit(f"FAIL: {message}")


def unpack_from(fmt, data, offset=0):
    return struct.unpack_from(fmt, data, offset)


def main():
    if len(sys.argv) != 3:
        fail("expected kpimg-x86.elf and raw kpimg-x86 paths")

    elf_path, raw_path = map(Path, sys.argv[1:])
    elf = elf_path.read_bytes()
    raw = raw_path.read_bytes()
    if len(elf) < 64 or elf[:7] != b"\x7fELF\x02\x01\x01":
        fail(f"{elf_path} is not a little-endian ELF64 image")

    header = unpack_from("<16sHHIQQQIHHHHHH", elf)
    shoff, shentsize, shnum, shstrndx = header[6], header[11], header[12], header[13]
    if shentsize != 64 or not shnum:
        fail("missing or invalid ELF64 section table")

    sections = []
    for index in range(shnum):
        values = unpack_from("<IIQQQQIIQQ", elf, shoff + index * shentsize)
        sections.append({
            "index": index,
            "name_offset": values[0],
            "type": values[1],
            "flags": values[2],
            "addr": values[3],
            "offset": values[4],
            "size": values[5],
            "link": values[6],
            "entsize": values[9],
        })

    def cstring(data, offset):
        end = data.find(b"\0", offset)
        if end < 0:
            fail("unterminated ELF string")
        return data[offset:end].decode("ascii")

    shstr = sections[shstrndx]
    shstr_data = elf[shstr["offset"]:shstr["offset"] + shstr["size"]]
    for section in sections:
        section["name"] = cstring(shstr_data, section["name_offset"])
    by_name = {section["name"]: section for section in sections}

    symbols = {}
    for section in sections:
        if section["type"] != SHT_SYMTAB:
            continue
        strings = sections[section["link"]]
        string_data = elf[strings["offset"]:strings["offset"] + strings["size"]]
        if section["entsize"] != 24:
            fail("unexpected ELF64 symbol entry size")
        for offset in range(section["offset"], section["offset"] + section["size"], 24):
            name_offset, info, other, shndx, value, size = unpack_from("<IBBHQQ", elf, offset)
            if name_offset:
                symbols[cstring(string_data, name_offset)] = value

    required = ("_kp_rela_start", "_kp_rela_end", "_kp_end", "printk", "kpver",
                "__kp_symbol_printk", "__kp_symbol_kpver")
    for name in required:
        if name not in symbols:
            fail(f"missing symbol {name}")

    start, end = symbols["_kp_rela_start"], symbols["_kp_rela_end"]
    if end < start or (end - start) % RELA_SIZE:
        fail("invalid _kp_rela_start/_kp_rela_end range")
    range_count = (end - start) // RELA_SIZE

    relocations = []
    for section in sections:
        if section["type"] != SHT_RELA:
            continue
        if section["entsize"] != RELA_SIZE:
            fail(f"unexpected relocation entry size in {section['name']}")
        if section["size"] and section["flags"] & 2:
            if section["addr"] < start or section["addr"] + section["size"] > end:
                fail(f"allocated relocation section outside runtime range: {section['name']}")
        for index in range(section["size"] // RELA_SIZE):
            target, info, addend = unpack_from(
                "<QQq", elf, section["offset"] + index * RELA_SIZE)
            if info & 0xFFFFFFFF == R_X86_64_RELATIVE:
                relocations.append((section["name"], target, addend))

    if any(addend == end for _, _, addend in relocations):
        fail("_kp_rela_end is referenced through a relocated pointer; the startup loop must use RIP-relative bounds")
    if not relocations or len(relocations) != range_count:
        fail(f"runtime range covers {range_count} of {len(relocations)} relative relocations")
    if symbols["_kp_end"] > len(raw):
        fail(f"raw blob is {len(raw)} bytes but _kp_end is {symbols['_kp_end']}")

    relocated = bytearray(raw)
    for _, target, addend in relocations:
        if target + 8 > len(raw) or addend < 0 or addend > len(raw):
            fail(f"invalid relocation target/addend: {target:#x}/{addend:#x}")
        struct.pack_into("<Q", relocated, target, RUNTIME_BASE + addend)

    relocation_by_target = {target: addend for _, target, addend in relocations}
    for exported, target in (("__kp_symbol_printk", "printk"),
                             ("__kp_symbol_kpver", "kpver")):
        record = symbols[exported]
        if record not in relocation_by_target:
            fail(f"{exported} has no relative relocation for its address field")
        addend = relocation_by_target[record]
        if addend != symbols[target]:
            fail(f"{exported} addend {addend:#x} != {target} address {symbols[target]:#x}")
        actual = unpack_from("<Q", relocated, record)[0]
        expected = RUNTIME_BASE + symbols[target]
        if actual != expected:
            fail(f"{exported} relocated to {actual:#x}, expected {expected:#x}")
        print(f"PASS: {exported} -> {actual:#x} (relocation at {record:#x})")

    print(f"PASS: {len(relocations)}/{range_count} relative relocations are covered")
    print(f"PASS: raw blob contains _kp_end ({len(raw)} bytes)")
    print(f"PASS: relocation simulation at {RUNTIME_BASE:#x}")


if __name__ == "__main__":
    main()
