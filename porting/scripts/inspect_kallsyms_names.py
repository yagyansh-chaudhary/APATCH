#!/usr/bin/env python3
"""Decode selected kallsyms names using offsets reported by kptools."""

import sys
import struct
from pathlib import Path

if len(sys.argv) != 5:
    raise SystemExit("usage: inspect_kallsyms_names.py flat names_off markers_off token_table_off")

data = Path(sys.argv[1]).read_bytes()
names, markers, tokens_offset = (int(value, 0) for value in sys.argv[2:])
tokens = []
position = tokens_offset
for _ in range(256):
    end = data.index(0, position)
    tokens.append(data[position:end])
    position = end + 1

position = names
index = 0
found = []
all_symbols = []
while position < markers:
    length = data[position]
    position += 1
    if length & 0x80:
        length = (length & 0x7f) | (data[position] << 7)
        position += 1
    encoded = data[position:position + length]
    position += length
    symbol = b"".join(tokens[value] for value in encoded).decode("latin1")
    all_symbols.append((index, symbol))
    if any(anchor in symbol for anchor in ("kallsyms", "linux_banner", "start_kernel", "__fentry__")):
        found.append((index, symbol))
    index += 1

print(f"decoded={index} final=0x{position:x} markers=0x{markers:x}")
print(f"first symbols: {all_symbols[:12]}")
print(f"last symbols: {all_symbols[-12:]}")
for offset in range(names - 32, names, 4):
    print(f"tail {offset:#x}: {data[offset:offset+4].hex()} u32={struct.unpack_from('<I', data, offset)[0]:#x}")
for index, symbol in found:
    print(f"{index:8d} {symbol}")
