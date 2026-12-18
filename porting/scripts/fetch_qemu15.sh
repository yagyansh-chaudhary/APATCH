#!/usr/bin/env bash
set -u
cd /root/kfetch || exit 1
# x86_load_linux is NOT in x86.c. Search whole repo via gitlab search API:
curl -sL --max-time 30 "https://gitlab.com/api/v4/projects/qemu-project%2Fqemu/search?scope=blobs&search=x86_load_linux&ref=v10.2.0" -o q_search.json 2>/dev/null
head -c 2000 q_search.json; echo
