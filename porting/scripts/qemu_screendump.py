#!/usr/bin/env python3
"""Capture a QEMU monitor screendump and convert PPM to PNG."""

import binascii
import json
import socket
import struct
import sys
import zlib
from pathlib import Path

if len(sys.argv) not in (3, 4):
    raise SystemExit("usage: qemu_screendump.py output.ppm output.png [qemu-monitor-path]")
ppm_path, png_path = Path(sys.argv[1]), Path(sys.argv[2])
monitor_path = sys.argv[3] if len(sys.argv) == 4 else ppm_path.as_posix()
with socket.create_connection(("127.0.0.1", 4445), timeout=10) as sock:
    sock.settimeout(10)
    sock.recv(4096)
    sock.sendall(b'{"execute":"qmp_capabilities"}\r\n')
    sock.recv(4096)
    command = json.dumps({"execute": "screendump", "arguments": {"filename": monitor_path}})
    sock.sendall(command.encode() + b"\r\n")
    response = sock.recv(4096)
    print(response.decode(errors="replace"))

data = ppm_path.read_bytes()
if not data.startswith(b"P6"):
    raise SystemExit("QEMU did not produce a P6 PPM")
parts = []
position = 0
while len(parts) < 4:
    end = data.index(b"\n", position)
    line = data[position:end]
    position = end + 1
    if not line.startswith(b"#"):
        parts.extend(line.split())
magic, width, height, max_value = parts[:4]
width, height, max_value = int(width), int(height), int(max_value)
pixels = data[position:]
if max_value != 255 or len(pixels) != width * height * 3:
    raise SystemExit(f"unsupported PPM layout: parts={parts[:4]!r}, width={width}, height={height}, max={max_value}, pixels={len(pixels)}")


def chunk(kind, payload):
    return struct.pack(">I", len(payload)) + kind + payload + struct.pack(">I", binascii.crc32(kind + payload) & 0xFFFFFFFF)


raw = b"".join(b"\x00" + pixels[y * width * 3:(y + 1) * width * 3] for y in range(height))
png = b"\x89PNG\r\n\x1a\n"
png += chunk(b"IHDR", struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0))
png += chunk(b"IDAT", zlib.compress(raw, 9))
png += chunk(b"IEND", b"")
png_path.write_bytes(png)
print(f"wrote {png_path}: {width}x{height}")
