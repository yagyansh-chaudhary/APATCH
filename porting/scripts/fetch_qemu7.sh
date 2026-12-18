#!/usr/bin/env bash
set -u
cd /root/kfetch || exit 1
# Try downloading the whole qemu tarball is too big. Instead use jsdelivr to list?
# jsdelivr can serve directory listings via data.jsdelivr API:
curl -sL --max-time 30 "https://data.jsdelivr.com/v1/packages/gh/qemu/qemu@v10.2.0?structure=flat" -o qemu_tree.json 2>/dev/null
echo "tree $(stat -c%s qemu_tree.json)"
python3 -I - <<'PYEOF'
import json
try:
    t = json.load(open("/root/kfetch/qemu_tree.json"))
    files = [f["name"] for f in t.get("files", [])]
    hits = [f for f in files if f.startswith("hw/i386/") and f.endswith(".c")]
    for h in hits: print(h)
except Exception as e:
    print("parse fail", e)
PYEOF
