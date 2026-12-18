#!/usr/bin/env bash
set -u
cd /root/kfetch || exit 1
# Maybe in qemu 10 the loader is in a new file: hw/i386/x86-load.c? or system/?
# Use gitlab API to list hw/i386 dir:
curl -sL --max-time 30 "https://gitlab.com/api/v4/projects/qemu-project%2Fqemu/repository/tree?path=hw/i386&ref=v10.2.0&per_page=100" -o q_tree.json
python3 -I - <<'PYEOF'
import json
try:
    t = json.load(open("/root/kfetch/q_tree.json"))
    for e in t:
        print(e["type"], e["path"])
except Exception as ex:
    print("fail", ex, open("/root/kfetch/q_tree.json").read()[:200])
PYEOF
