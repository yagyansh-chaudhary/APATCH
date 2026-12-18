#!/usr/bin/env bash
set -u
cd /root/kfetch || exit 1
curl -sL --max-time 30 "https://gitlab.com/api/v4/projects/qemu-project%2Fqemu/repository/tree?path=hw/i386&ref=v10.2.0&per_page=100&page=2" -o q_tree2.json
python3 -I - <<'PYEOF'
import json
try:
    t = json.load(open("/root/kfetch/q_tree2.json"))
    for e in t:
        if e["path"].endswith(".c"): print(e["path"])
except Exception as ex:
    print("fail", ex)
PYEOF
# x86.c is the one; but 15K... maybe loader moved into hw/i386/x86.c in master only.
# Let's just grep q10 pc.c for load_linux body (maybe defined there in v10?):
grep -n "load_linux\|gunzip" q10_pc.c | head
