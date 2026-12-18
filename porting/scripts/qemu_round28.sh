#!/usr/bin/env bash
# Round 28: K030 file size 0xeaa400 (stream fit slot), T_revert file 0xeab99f
# (stream did NOT fit slot -> grew into tail, appended tail after stream =>
# kernel_info_offset now points at wrong place => boot fails). So the real rule:
# the stream MUST fit the original payload slot; payload_length must equal the
# actual stream length; the tail must stay at its original file offsets.
#
# K030 boots (blob up to file 0x2096ed0 = blob+0x5e00). K031 (blob+0x5f00) breaks
# — but K031's stream (0xe944cf + more) — did it fit the slot? K031 file size?
# If K031's stream exceeded the slot, its failure is a GEOMETRY artifact, not
# content. Check K031 file size: if > 0xeaa400, inconclusive.
set -u
python3 -I - /root/qemu23work/K031.bzImage /root/qemu23work/K030.bzImage /root/qemu23work/K028.bzImage <<'PYEOF'
import struct, os, sys
for p in sys.argv[1:]:
    d = open(p, "rb").read()
    pl = struct.unpack("<I", d[0x24c:0x250])[0]
    print(os.path.basename(p), "file", hex(len(d)), "plen", hex(pl), "slot_stock=0xe978ae", "fits_slot", pl <= 0xe978ae, "file==stock_size", len(d) == 0xeaa400)
PYEOF
