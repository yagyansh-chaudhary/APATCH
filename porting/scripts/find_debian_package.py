#!/usr/bin/env python3
"""Print Filename and Size for an exact package in a Debian Packages.xz index."""

import lzma
import re
import sys
from pathlib import Path

if len(sys.argv) != 3:
    raise SystemExit("usage: find_debian_package.py Packages.xz exact-package-name")
text = lzma.decompress(Path(sys.argv[1]).read_bytes()).decode("utf-8")
for paragraph in text.split("\n\n"):
    if re.search(rf"^Package: {re.escape(sys.argv[2])}$", paragraph, re.M):
        filename = re.search(r"^Filename: (.+)$", paragraph, re.M)
        size = re.search(r"^Size: (\d+)$", paragraph, re.M)
        print(filename.group(1).strip())
        print(size.group(1) if size else "unknown")
        break
else:
    raise SystemExit(f"package not found: {sys.argv[2]}")
