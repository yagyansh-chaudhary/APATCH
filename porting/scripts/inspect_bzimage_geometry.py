#!/usr/bin/env python3
"""Print bzImage size and syssize arithmetic."""

import struct
import sys
from pathlib import Path

for name in sys.argv[1:]:
    data = Path(name).read_bytes()
    syssize = struct.unpack_from("<I", data, 0x1F4)[0]
    payload_length = struct.unpack_from("<I", data, 0x24C)[0]
    init_size = struct.unpack_from("<I", data, 0x260)[0]
    print(f"{name}: file={len(data):#x}, syssize={syssize * 16:#x}, "
          f"file-syssize={len(data) - syssize * 16:#x}, payload_length={payload_length:#x}, init_size={init_size:#x}")
