#!/usr/bin/env python3
"""Control test: restore original setup/PE headers, keep new payload/init_size."""

import struct
import sys
from pathlib import Path

if len(sys.argv) != 4:
    raise SystemExit("usage: restore_boot_headers.py original patched output")
original, patched, output = (Path(value) for value in sys.argv[1:])
base = original.read_bytes()
data = bytearray(patched.read_bytes())
payload_length = struct.unpack_from("<I", data, 0x24C)[0]
init_size = struct.unpack_from("<I", data, 0x260)[0]
data[:0x5000] = base[:0x5000]
struct.pack_into("<I", data, 0x24C, payload_length)
struct.pack_into("<I", data, 0x260, init_size)
if output.exists():
    raise SystemExit(f"refusing to overwrite {output}")
output.write_bytes(data)
print(f"wrote {output}: original boot headers, payload_length={payload_length:#x}, init_size={init_size:#x}")
