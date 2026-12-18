#!/usr/bin/env python3
"""Print the newest bookworm amd64 kernel package and its repository path."""

import lzma
import re
import sys
from pathlib import Path

if len(sys.argv) != 2:
    raise SystemExit("usage: find_debian_kernel.py Packages.xz")

text = lzma.decompress(Path(sys.argv[1]).read_bytes()).decode("utf-8")
candidates = []
for paragraph in text.split("\n\n"):
    package = re.search(r"^Package: (linux-image-6\.1\.0-(\d+)-amd64)$", paragraph, re.M)
    filename = re.search(r"^Filename: (.+)$", paragraph, re.M)
    if package and filename:
        candidates.append((int(package.group(2)), package.group(1), filename.group(1).strip()))
if not candidates:
    available = re.findall(r"^Package: (linux-image[^\n]*)$", text, re.M)
    raise SystemExit("no bookworm amd64 kernel image found; available: " + ", ".join(available[:30]) +
                     f"; index has {len(text)} decoded bytes and starts with {text[:120]!r}")
_, package, filename = max(candidates)
print(package)
print(filename)
