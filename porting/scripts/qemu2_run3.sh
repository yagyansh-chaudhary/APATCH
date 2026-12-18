#!/usr/bin/env bash
# qemu2_run3.sh — pin down the 'uncompression error' in rtB-fit:
#  (i) rtB-fit with nokaslr and -d in_asm,int,cpu_reset to catch the RIP at the
#      moment the error is printed (the decompressor prints via early putchar,
#      and we trace the last executed blocks before halt).
#  (j) rtB-fit with nokaslr but with the payload_length field patched in a COPY
#      to the actual stream length (0xe29946) + init_size adjusted — tests the
#      hypothesis that the header/stream mismatch breaks the boot stub.
#  (k) stock with nokaslr but payload_length field artificially enlarged by the
#      same slack — control: if stock then also fails, the header field is the
#      culprit.
# Kernel images are only ever passed as -kernel file arguments; the patched
# copies are written to /root/qemu2work (outside the project data dir).
set -u
BT="/mnt/c/Users/user/Desktop/apatch/APATCH PORT/porting/build/boottest"
WORK=/root/qemu2work
APPEND="console=ttyS0,115200 earlyprintk=serial,ttyS0,115200 loglevel=7 nokaslr"

# build patched copies
python3 - "$BT/rtB-fit.bzImage" "$BT/wsl2-kernel.bzImage" "$WORK" <<'PYEOF'
import struct, zlib, sys, os
rtb, stock, work = sys.argv[1], sys.argv[2], sys.argv[3]
b = bytearray(open(rtb, "rb").read())
# find actual stream length
blob = bytes(b[0x42c4:0x42c4+0xe978ae])
d = zlib.decompressobj(16 + zlib.MAX_WBITS)
d.decompress(blob)
consumed = 0xe978ae - len(d.unused_data)
print("rtB-fit actual stream len:", hex(consumed))
# (j) copy with payload_length = actual stream len
j = bytearray(b)
struct.pack_into("<I", j, 0x24c, consumed)
init = (0x42c4 + consumed + 15) // 16
struct.pack_into("<I", j, 0x260, init)
open(os.path.join(work, "rtBfit_lenfix.bzImage"), "wb").write(bytes(j))
print("wrote rtBfit_lenfix.bzImage payload_len", hex(consumed), "init_size", hex(init))
# (k) stock copy with payload_length = stock + slack (same mismatch as rtB-fit)
s = bytearray(open(stock, "rb").read())
lns = struct.unpack_from("<I", s, 0x24c)[0]
struct.pack_into("<I", s, 0x24c, lns + (0xe978ae - consumed))
open(os.path.join(work, "stock_lenbig.bzImage"), "wb").write(bytes(s))
print("wrote stock_lenbig.bzImage payload_len", hex(lns + (0xe978ae - consumed)))
PYEOF

run() { # name kernel
  timeout 45 qemu-system-x86_64 -m 2048 -kernel "$2" -append "$APPEND" \
    -display none -serial "file:$BT/qemu2_$1_console.txt" -no-reboot \
    -d int,cpu_reset -D "$BT/qemu2_$1.log" >/dev/null 2>&1
  echo "$1 rc=$? console=$(stat -c%s "$BT/qemu2_$1_console.txt" 2>/dev/null) log=$(stat -c%s "$BT/qemu2_$1.log" 2>/dev/null)"
}

# (i) rtB-fit nokaslr with in_asm trace
timeout 45 qemu-system-x86_64 -m 2048 -kernel "$BT/rtB-fit.bzImage" -append "$APPEND" \
  -display none -serial "file:$BT/qemu2_i_console.txt" -no-reboot \
  -d in_asm,int,cpu_reset -D "$BT/qemu2_i.log" >/dev/null 2>&1
echo "i rc=$? console=$(stat -c%s "$BT/qemu2_i_console.txt" 2>/dev/null) log=$(stat -c%s "$BT/qemu2_i.log" 2>/dev/null)"

# (j) length-fixed rtB-fit
run j "$WORK/rtBfit_lenfix.bzImage"

# (k) stock with enlarged payload_length
run k "$WORK/stock_lenbig.bzImage"

for v in i j k; do
  echo "=== qemu2_${v}_console.txt ==="
  head -12 "$BT/qemu2_${v}_console.txt" 2>/dev/null
done
