#!/usr/bin/env python3
"""Write a reproducible gzip-compressed newc initramfs with explicit modes."""

import gzip
import sys
from pathlib import Path

if len(sys.argv) != 3:
    raise SystemExit("usage: pack_newc_initramfs.py root-dir output.cpio.gz")
root = Path(sys.argv[1])
output = Path(sys.argv[2])
archive = bytearray()
inode = 1


def pad4():
    archive.extend(b"\0" * ((-len(archive)) & 3))


def add(name, mode, data=b"", nlink=1):
    global inode
    encoded = name.encode("utf-8") + b"\0"
    fields = (
        inode, mode, 0, 0, nlink, 0, len(data), 0, 0, 0, 0, len(encoded), 0,
    )
    archive.extend(b"070701")
    archive.extend("".join(f"{value:08x}" for value in fields).encode("ascii"))
    archive.extend(encoded)
    pad4()
    archive.extend(data)
    pad4()
    inode += 1


entries = [root] + sorted(root.rglob("*"), key=lambda path: path.relative_to(root).as_posix())
for path in entries:
    relative = "." if path == root else "./" + path.relative_to(root).as_posix()
    if path.is_symlink():
        raise SystemExit(f"symlinks are not accepted in this test initramfs: {path}")
    if path.is_dir():
        add(relative, 0o040755, nlink=2)
    elif path.is_file():
        mode = 0o100755 if path.name == "init" and path.parent == root else 0o100644
        add(relative, mode, path.read_bytes())
    else:
        raise SystemExit(f"unsupported initramfs entry: {path}")

add("TRAILER!!!", 0, nlink=1)
while len(archive) % 512:
    archive.append(0)
output.write_bytes(gzip.compress(bytes(archive), compresslevel=9, mtime=0))
print(f"wrote {output}: {output.stat().st_size} bytes")
