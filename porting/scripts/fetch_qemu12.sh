#!/usr/bin/env bash
set -u
cd /root/kfetch || exit 1
python3 -I - <<'PYEOF'
import json
t = json.load(open("/root/kfetch/q_tree2.json"))
for e in t:
    print(e["type"], e["path"])
PYEOF
