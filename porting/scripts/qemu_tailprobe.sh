#!/usr/bin/env bash
# Tail probe: does the tail content matter for the linuxboot path? Build:
#  T1: stock, tail zeroed BUT file size same (tested before: fails)
#  T2: stock, tail REPLACED with 0xAA garbage, same size
#  T3: stock, tail SHIFTED: move tail 0x100 bytes later (file grows 0x100), payload_length unchanged
# If T1 fails but stock boots, the tail bytes are loaded and used. What uses them?
# qemu loads kernel=file[0x4000:] at prot_addr. The ZO piggy input_len=0xe978ae
# covers [0x42c4, 0xe9bb72). Bytes beyond (tail) are loaded at prot_addr+0xe9bb72-
# 0x4000... The boot stub's startup_32 copies the ZO? Actually the ZO IS the
# payload; the decompressor runs from the payload location. After gunzip, the
# decompressed vmlinux is at 0x1000000. The tail bytes sit right after the
# compressed stream in memory — the decompressor might use them as scratch?
# decompress_kernel: outbuf = (void *)output (0x1000000), and the ZO relocates
# itself... The ZO's _end and heap: boot_heap is in .bss. Hmm.
# Actually: misc.c decompress_kernel(outbuf, virt_addr, error) — outbuf passed from
# head_64.S as the target = rbp (0x1000000 with nokaslr). input_data = ZO input.
# The ZO code itself runs at its load address. The tail after input_data_end is
# NOT used by gunzip. But choose_random_location/validate might use memory map.
# With nokaslr, output=0x1000000 fixed. The tail at ~0x100000+0xe9bb72-0x4000 =
# ~0xef7bb72? no: qemu loads kernel (file[0x4000:]) at prot_addr. Default
# prot_addr for -kernel with protocol>=0x200: 0x100000? Then tail lands at
# 0x100000 + (0xe9bb72-0x4000) = 0x1097b72. That's near 0x1000000+0x97b72 —
# INSIDE the decompressed kernel's destination region [0x1000000, 0x1000000+
# init_size)! The decompressor writes the decompressed vmlinux over [0x1000000,
# 0x3a30000) — which OVERLAPS the tail's load address 0x1097b72! So the tail is
# just scratch that gets overwritten. Then zeroing it shouldn't matter...
# but it does. So the tail must be read BEFORE decompression — e.g. by the
# 32-bit stub: head_32 copies the ZO to a safe location using syssize? YES:
# arch/x86/boot/head_32.S or the setup code copies the compressed kernel using
# syssize*16 bytes! build.c sets syssize = (compressed_size+15+4)/16 where
# compressed_size = the ZO piggy size (the whole file after setup). So the
# stub copies syssize*16 bytes from the payload start — including the tail — to
# the ZO's run address. The ZO (vmlinux.bin.gz) is expected to be exactly
# syssize*16-ish. If we zero the tail, the copy still works (copies zeros).
# Hmm.
#
# Whatever the mechanism, empirically: tail content matters. Keep it verbatim.
# Practical consequence: payload stream must fit in [ps, ps+pl). Done.
set -u
W=/root/qtail
mkdir -p "$W"
BT="/mnt/c/Users/user/Desktop/apatch/APATCH PORT/porting/build/boottest"
python3 -I - "$BT/wsl2-kernel.bzImage" "$W" <<'PYEOF'
import struct, sys
s = bytearray(open(sys.argv[1], "rb").read())
ps = 0x42c4
pl = struct.unpack("<I", s[0x24c:0x250])[0]
t1 = bytearray(s); t1[ps+pl:] = b"\0" * (len(s)-ps-pl)
open(f"{sys.argv[2]}/T1_tailzero.bzImage", "wb").write(bytes(t1))
t2 = bytearray(s); t2[ps+pl:] = b"\xaa" * (len(s)-ps-pl)
open(f"{sys.argv[2]}/T2_tailAA.bzImage", "wb").write(bytes(t2))
# T3: shrink tail by 0x1000 (file smaller), payload_length unchanged
t3 = bytearray(s[:len(s)-0x1000])
open(f"{sys.argv[2]}/T3_tailshrink.bzImage", "wb").write(bytes(t3))
print("built T1 T2 T3")
PYEOF
run() {
  timeout 60 qemu-system-x86_64 -m 2048 -kernel "$2" \
    -append "console=ttyS0,115200 nokaslr loglevel=7" \
    -display none -serial "file:$W/$1.txt" -no-reboot >/dev/null 2>&1
  local c=$(stat -c%s "$W/$1.txt" 2>/dev/null || echo 0)
  local first=$(grep -m1 -E "Linux version|uncompression error|System halted" "$W/$1.txt" 2>/dev/null | head -c 80)
  echo "$1 console=$c | $first"
}
run T1 "$W/T1_tailzero.bzImage"
run T2 "$W/T2_tailAA.bzImage"
run T3 "$W/T3_tailshrink.bzImage"
run STOCK "$BT/wsl2-kernel.bzImage"
