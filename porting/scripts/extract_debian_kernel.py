#!/usr/bin/env python3
"""Extract only boot/vmlinuz-* from a Debian .deb, without running package code."""

import hashlib
import io
import sys
import tarfile
from pathlib import Path

if len(sys.argv) != 3:
    raise SystemExit("usage: extract_debian_kernel.py kernel.deb output.bzImage")

deb_path = Path(sys.argv[1])
output = Path(sys.argv[2])
data = deb_path.read_bytes()
if not data.startswith(b"!<arch>\n"):
    raise SystemExit("not a Debian ar archive")

position = 8
tar_data = None
while position + 60 <= len(data):
    header = data[position:position + 60]
    position += 60
    if header[58:60] != b"`\n":
        raise SystemExit("invalid ar member header")
    name = header[:16].decode("ascii").strip().rstrip("/")
    size = int(header[48:58].decode("ascii").strip())
    payload = data[position:position + size]
    position += size + (size & 1)
    if name.startswith("data.tar"):
        tar_data = payload
        break
if tar_data is None:
    raise SystemExit("Debian package has no data.tar member")

with tarfile.open(fileobj=io.BytesIO(tar_data), mode="r:*") as archive:
    kernels = [member for member in archive.getmembers()
               if member.isfile() and member.name.lstrip("./").startswith("boot/vmlinuz-")]
    if len(kernels) != 1:
        raise SystemExit(f"expected one boot/vmlinuz-* member, found {len(kernels)}")
    member = kernels[0]
    kernel = archive.extractfile(member).read()

if output.exists():
    raise SystemExit(f"refusing to overwrite existing output: {output}")
output.parent.mkdir(parents=True, exist_ok=True)
output.write_bytes(kernel)
print(f"extracted {member.name}: {len(kernel)} bytes")
print(f"sha256={hashlib.sha256(kernel).hexdigest()}")
print(output)
