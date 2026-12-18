#!/usr/bin/env bash
# Run the kernel-inflate harness on stock and rtB payloads.
set -u
cd /root/kfetch
BT="/mnt/c/Users/user/Desktop/apatch/APATCH PORT/porting/build/boottest"
echo "== stock payload (payload_length=0xe978ae, actual stream same) =="
./harness/kerninflate "$BT/wsl2-kernel.bzImage" 42c4 e978ae; echo "rc=$?"
echo "== rtB-fit payload as-is (payload_length=0xe978ae, stream=0xe29946 + zeros) =="
./harness/kerninflate "$BT/rtB-fit.bzImage" 42c4 e978ae; echo "rc=$?"
echo "== rtB-fit payload truncated to actual stream (0xe29946) =="
./harness/kerninflate "$BT/rtB-fit.bzImage" 42c4 e29946; echo "rc=$?"
echo "== stock payload with extra zeros appended (0xe978ae + 0x6df68) =="
python3 -I - "$BT/wsl2-kernel.bzImage" <<'PYEOF'
import struct, sys
src = sys.argv[1]
d = bytearray(open(src, "rb").read())
# grow payload_length to include the zero tail slack, keeping file size
d[0xe9bb72:0xe9bb72] = b"\0" * 0x6df68  # extend file
struct.pack_into("<I", d, 0x24c, 0xe978ae + 0x6df68)
open("/root/kfetch/stock_biglen.bzImage", "wb").write(bytes(d))
print("wrote stock_biglen.bzImage, payload_length=0x%x" % (0xe978ae + 0x6df68))
PYEOF
./harness/kerninflate /root/kfetch/stock_biglen.bzImage 42c4 $((0xe978ae + 0x6df68)); echo "rc=$?"
