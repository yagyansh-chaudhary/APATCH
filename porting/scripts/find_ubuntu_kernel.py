#!/usr/bin/env python3
"""Print the newest generic Ubuntu kernel package path from Packages.xz."""

import lzma
import re
import sys
from pathlib import Path

if len(sys.argv) != 2:
    raise SystemExit("usage: find_ubuntu_kernel.py Packages.xz")
text = lzma.decompress(Path(sys.argv[1]).read_bytes()).decode("utf-8")
candidates = []
for paragraph in text.split("\n\n"):
    package = re.search(r"^Package: linux-image-(\d+\.\d+\.\d+)-(\d+)-generic$", paragraph, re.M)
    filename = re.search(r"^Filename: (.+)$", paragraph, re.M)
    if package and filename:
        series = tuple(int(value) for value in package.group(1).split("."))
        candidates.append((series, int(package.group(2)), filename.group(1).strip()))
if not candidates:
    raise SystemExit("no generic Ubuntu kernel image found")
_, _, filename = max(candidates)
print(filename)
