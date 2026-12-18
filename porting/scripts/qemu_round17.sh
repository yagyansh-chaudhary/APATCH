#!/usr/bin/env bash
# Round 17: qemu -kernel loads kernel = file[setup_size:file_size]. The boot stub
# (arch/x86/boot/head_32/64 in the setup part) runs; the ZO piggy (payload) is
# decompressed. The TAIL (after payload_length) is loaded into memory at
# prot_addr + setup_size + payload_length and the header field at 0x264/0x268
# (kernel_info_offset etc.) may point into it. We saw kernel_info_offset=0xea4700
# which is INSIDE THE TAIL (file offset 0xea4700 > 0xe9bb72)! So the tail is
# REQUIRED: it contains kernel_info (and the CRC at the end). Zeroing it breaks
# the boot (probably the EFI stub or the boot stub reads kernel_info).
#
# CONCLUSION for the repack: DO NOT zero or truncate the tail. Keep the ENTIRE
# tail verbatim. The payload slot is exactly [payload_start, payload_start +
# payload_length), and payload_length must equal the actual stream length.
# The stream must fit in the ORIGINAL payload_length (0xe978ae) — cannot grow
# into the tail (that would clobber kernel_info at 0xea4700 etc.).
#
# So the compressor MUST produce a stream <= 0xe978ae that the kernel accepts.
# Working: gzip -9 -n (stock), zlib -9 gzip (G booted), libdeflate -9 (ld9 booted).
# Failing: libdeflate -10/11/12, zopfli.
# Patched-elf sizes: gzip9=0xea6244 (too big), zlib9=0xea335e (too big),
# ld9=0xe9da6d (too big by 0x26bf!), ld8=0xe9de66 (too big).
# => None of the boot-proven compressors fit the slot for the patched elf!
#
# Options:
#  a) Find why ld10+ fails and fix the stream (e.g. libdeflate --threads? no).
#  b) Shrink the patched ELF: the kpimg blob is ~0x103000 bytes (0x20cb887-0x20910d0).
#     Can't shrink easily.
#  c) Check if libdeflate -9 with a larger window or different settings fits:
#     libdeflate-gzip has only levels. But we can LINK libdeflate and use
#     libdeflate_gzip_compress with custom? The CLI only exposes level.
#  d) Use zlib with level 9, memLevel 9, and Z_FILTERED? bigger. Z_RLE? much bigger.
#  e) zlib 9 with memLevel 8 gave 0xe944cf on STOCK elf (booted? G_stockelf_zlib9
#     used memLevel=8? no, G used default ml=8 strat=default -> booted, len 0xe944cf).
#     On PATCHED elf zlib -9 ml8 = 0xea335e (too big).
#  f) INCREMENTAL gzip: since only 8 regions changed, gzip the stock elf with a
#     preset dictionary = stock elf? gzip has no preset dict. zlib does!
#     zlib deflateSetDictionary with the stock elf as dictionary could compress
#     the patched elf much smaller (the common 43MB is "known"). BUT the kernel's
#     inflate would need the same dictionary — IT DOESN'T HAVE IT. A gzip stream
#     using a preset dictionary is NOT decodable without the dictionary. DEAD END.
#  g) Use the kernel's OWN build path: mkpiggy + gzip via the kernel Makefile
#     (gzip -9 -n) — same as gzip CLI. too big.
#  h) Accept ld9 (0xe9da6d) but SHRINK the payload by 0x26bf bytes elsewhere?
#     No — payload is the whole vmlinux ELF.
#  i) Reduce the kpimg size? It's already minimal?
#  j) Investigate WHY ld10-12 fail: maybe it's not the level but a specific
#     block construct. If we can post-process the ld12 stream to avoid that
#     construct... complex.
#  k) Use xz/lzma? Kernel decompressor is gzip-only for this image (payload magic 1f8b,
#     CONFIG_KERNEL_GZIP). Can't switch.
#  l) pigz -9 -n -i (independent blocks)? pigz output is still standard gzip and
#     uses zlib — same size as zlib. But pigz with -11? pigz max is -11? Actually
#     pigz -11 uses zlib level 9 max. Same as zlib.
#  m) Try zopfli with fewer iterations (e.g. --i 15) — round3 zopfli -i15 on rtB
#     elf gave 0xe2913f and FAILED. zopfli any level fails.
#  n) Check if the failure of ld10-12 is due to a SPECIFIC feature: maybe
#     libdeflate >= 10 uses "near-optimal parsing" producing blocks with
#     distance codes the kernel's OLD inflate (zlib 1.2.3) mis-handles? Unlikely
#     but the empirical fact stands. What about libdeflate -9 with --zlib? no.
#
# NEXT EXPERIMENT: take the ld12 stream of the PATCHED elf (0xe29946, fits slot)
# and test in qemu with tail VERBATIM and payload_length=0xe29946 (fix_ld12 in
# round4 did exactly this and FAILED). And ld9 patched with plen=0xe9da6d growing
# into tail clobbered kernel_info -> failed. So: we need stream <= 0xe978ae that
# boots. Let's test zlib -9 with memLevel=9 on patched elf (0xe9b8ae) — too big.
# zlib level 9 can't fit. gzip can't fit. ld9 can't fit (by 11KB). ld10 fits but
# doesn't boot.
#
# IDEA: hybrid stream — use libdeflate -10 (fits slot, fails boot) but identify
# the failing construct. Let's diff block structures of ld9 (boots) vs ld10 (fails)
# on the SAME patched elf using deflate_walk with a cap, and find the first
# structural difference (e.g. ld10 uses a block with hdist=... or a length code).
set -u
W=/root/qemu17work
mkdir -p "$W"
BT="/mnt/c/Users/user/Desktop/apatch/APATCH PORT/porting/build/boottest"
python3 -I - "$BT/wsl2-kernel.bzImage" "$BT/rtB-fit.bzImage" "$W" <<'PYEOF'
import struct, zlib, subprocess, os, sys, tempfile
stock_p, rtb_p, W = sys.argv[1], sys.argv[2], sys.argv[3]
s = open(stock_p, "rb").read()
rtb = open(rtb_p, "rb").read()
ps = 0x42c4
do = zlib.decompressobj(47)
elf = do.decompress(rtb[ps:])
tmp = tempfile.mkdtemp(); elfp = os.path.join(tmp, "v"); open(elfp, "wb").write(elf)
for name, lvl in (("ld9", "-9"), ("ld10", "-10")):
    st = subprocess.run(["libdeflate-gzip", lvl, "-c", elfp], capture_output=True, timeout=900).stdout
    open(f"{W}/{name}.gz", "wb").write(st)
    print(name, hex(len(st)))
PYEOF
python3 -I /root/kfetch/deflate_walk.py 2>/dev/null | head -1 || true
# walk both with a patched deflate_walk that takes files
python3 -I - "$W/ld9.gz" "$W/ld10.gz" <<'PYEOF'
import sys
sys.argv = ["x", "/dev/null"]
exec(open("/root/kfetch/deflate_walk.py").read().replace('elf_path = sys.argv[1]', 'elf_path=None').replace(
    'gz = subprocess.run(["gzip", "-9", "-n", "-c", elf_path], capture_output=True).stdout',
    'gz = open(sys.argv[1], "rb").read()').replace(
    'ld = subprocess.run(["libdeflate-gzip", "-12", "-c", elf_path], capture_output=True).stdout',
    'ld = open(sys.argv[2], "rb").read()'))
PYEOF
