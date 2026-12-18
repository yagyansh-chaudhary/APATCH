#!/usr/bin/env bash
# Round 16: the grown file (0xe9c464) fails even for V0_stock. Hypothesis: qemu
# -kernel computes setup_size from header[0x1f1] and loads kernel = file[setup_size:].
# That includes our payload AND the zero pad AND the trailing 4 bytes — fine.
# But maybe qemu ALSO reads header payload fields? No. Then why does stock boot
# (file 0xeaa400) but V0_stock (file 0xe9c464, payload_length same, init_size same,
# syssize DIFFERENT) not? D_syssize1 booted in round6 though (syssize+1 ok).
# Difference: V0 file is SMALLER than stock (0xe9c464 < 0xeaa400) — the tail slack
# is gone. qemu loads kernel_size = filesize - setup_size; the boot stub reads
# input_len = payload_length = 0xe978ae from header — same. Should boot...
# Unless qemu reads BEYOND file end? It allocated kernel_size and fw_cfg copies only
# that. The boot stub gets input_data pointer + input_len from the ZO piggy
# symbols (z_input_len baked into header.S payload_length field = 0xe978ae) — same.
# Hmm but the ZO decompressor code itself is INSIDE the payload; its z_input_len
# symbol is patched by build.c at build time from the piggy; we kept the header
# field at 0xe978ae — matches stream. So why fail?
#
# WAIT: maybe the issue is the setup header field at 0x1f4 syssize: qemu uses
# header[0x1f1] only. But the LINUX boot stub (arch/x86/boot) uses syssize? No.
#
# Let me diff V0_stock.bzImage vs stock file directly: bytes 0..0x42c4 identical?
# payload region should be identical (gz == stock stream). Then only the tail
# differs (V0 tail is zeros, stock tail has content!). THE TAIL HAS CONTENT
# (0xe88e bytes incl. code-like bytes at 0xe9bb72+0xe). qemu loads the whole
# file[setup_size:] as "kernel" and passes kernel_size to fw_cfg; the LINUX
# stub gets the whole thing. The tail content might be REQUIRED: e.g. it could
# be the EFI PE/COFF relocation table or the "kernel_info" / setup_data that
# the EFI stub or PVH path needs. But with -kernel (linuxboot), the stub is
# arch/x86/boot startup which doesn't need the tail... yet stock boots and V0
# doesn't. Test: V0 + stock tail appended verbatim (file grows back to 0xeaa400,
# payload_length still 0xe978ae): if that boots, the tail content matters.
set -u
W=/root/qemu16work
mkdir -p "$W"
BT="/mnt/c/Users/user/Desktop/apatch/APATCH PORT/porting/build/boottest"
python3 -I - "$BT/wsl2-kernel.bzImage" "$W" <<'PYEOF'
import struct, zlib, sys
stock_p, W = sys.argv[1], sys.argv[2]
s = open(stock_p, "rb").read()
ps = 0x42c4
pl = struct.unpack("<I", s[0x24c:0x250])[0]
# V0b: stock header+payload (verbatim), but tail REPLACED with zeros, file size SAME
v = bytearray(s)
v[ps + pl:] = b"\0" * (len(s) - ps - pl)
open(f"{W}/V0b_tailzero.bzImage", "wb").write(bytes(v))
print("built V0b_tailzero (stock payload, zeroed tail, same size)")
# V0c: stock verbatim copy (control)
open(f"{W}/V0c_stock.bzImage", "wb").write(s)
print("built V0c_stock")
PYEOF
run() {
  timeout 90 qemu-system-x86_64 -m 2048 -kernel "$2" \
    -append "console=ttyS0,115200 nokaslr loglevel=7" \
    -display none -serial "file:$W/$1.txt" -no-reboot >"$W/$1.err" 2>&1
  echo "$1 rc=$? console=$(stat -c%s "$W/$1.txt" 2>/dev/null)"
  grep -m2 -E "Linux version|uncompression|System halted" "$W/$1.txt" 2>/dev/null
}
run V0b_tailzero "$W/V0b_tailzero.bzImage"
run V0c_stock "$W/V0c_stock.bzImage"
