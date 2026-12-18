#!/usr/bin/env bash
# Triage the triple fault RIP in ld9p log: find the last exceptions before triple fault.
set -u
W=/root/qemu11work
grep -n "v=08\|v=0d\|v=0e\|Triple\|check_exception" "$W/ld9p.log" | tail -20
echo ==== last 40 lines ====
tail -40 "$W/ld9p.log"
