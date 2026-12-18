#!/usr/bin/env python3
"""Extract the decompressed ELF from a conventional gzip x86 bzImage."""
import gzip
import struct
import sys
from pathlib import Path


def main() -> int:
    if len(sys.argv) != 3:
        print(f"Usage: {sys.argv[0]} INPUT.bzImage OUTPUT.elf", file=sys.stderr)
        return 2
    source = Path(sys.argv[1])
    destination = Path(sys.argv[2])
    data = source.read_bytes()
    if len(data) < 0x264 or data[0x202:0x206] != b"HdrS":
        raise ValueError("not a supported x86 bzImage")
    setup_sects = data[0x1F1] or 4
    protected_start = (setup_sects + 1) * 512
    payload_offset, payload_length = struct.unpack_from("<II", data, 0x248)
    start = protected_start + payload_offset
    end = start + payload_length
    if start > len(data) or end > len(data):
        raise ValueError("payload range lies outside input")
    elf = gzip.decompress(data[start:end])
    if not elf.startswith(b"\x7fELF"):
        raise ValueError("decompressed payload is not an ELF image")
    if destination.exists():
        raise FileExistsError(f"refusing to overwrite {destination}")
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_bytes(elf)
    print(f"payload=0x{start:x}+0x{payload_length:x} elf=0x{len(elf):x} output={destination}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
