#!/usr/bin/env python3
# Take rtB elf, find the injected blob region [blob_start, blob_end) and the
# trampoline + hook, then build N variants where the blob is truncated to k bytes
# (rest zeroed), phdr filesz adjusted to cover only blob[0:k]+trampoline, and
# hook reverted to stock (NOP). Recompress with zlib9. For k in a set of sizes,
# report stream size vs slot 0xe978ae.
import struct, zlib, sys

stock_p = "/mnt/c/Users/user/Desktop/apatch/APATCH PORT/porting/build/boottest/wsl2-kernel.bzImage"
rtb_p = "/mnt/c/Users/user/Desktop/apatch/APATCH PORT/porting/build/boottest/rtB-fit.bzImage"
s = open(stock_p, "rb").read()
rtb = open(rtb_p, "rb").read()
ps = 0x42c4
do = zlib.decompressobj(47)
stock_elf = bytearray(do.decompress(s[ps:]))
do2 = zlib.decompressobj(47)
rtb_elf = bytearray(do2.decompress(rtb[ps:]))

phoff = struct.unpack("<Q", stock_elf[0x20:0x28])[0]
ph0 = phoff
off0, va0, pa0, fsz0, msz0, al0 = struct.unpack("<QQQQQQ", stock_elf[ph0 + 8:ph0 + 56])
print(f"stock ph0: off={off0:#x} pa={pa0:#x} fsz={fsz0:#x}")
# rtB ph0
off1, va1, pa1, fsz1, msz1, al1 = struct.unpack("<QQQQQQ", rtb_elf[ph0 + 8:ph0 + 56])
print(f"rtB   ph0: off={off1:#x} pa={pa1:#x} fsz={fsz1:#x}")
# blob starts at file 0x20910d0 (first diff after phdr)
blob_file_start = 0x20910d0
# hook at 0x24afb05 (file) — revert to stock
hook = 0x24afb05
# blob end: last diff before hook region; from round19 coarse regions the blob
# spans 0x20910d0..0x20cb888. trampoline at ~0x20cb880.
blob_end = 0x20cb888
print(f"blob file range: {blob_file_start:#x}..{blob_end:#x} size {blob_end-blob_file_start:#x}")

PL_SLOT = 0xe978ae

def stream_size(elf):
    co = zlib.compressobj(9, zlib.DEFLATED, 15 + 16, 8, zlib.Z_DEFAULT_STRATEGY)
    return len(co.compress(bytes(elf)) + co.flush())

# baseline: rtB elf full
print("rtB full stream:", hex(stream_size(rtb_elf)))
# truncate blob to k bytes (zero the rest), shrink phdr filesz accordingly, revert hook
for k in (0x80000, 0x90000, 0xa0000, 0xb0000, 0xc0000, 0xd0000, 0xe0000, 0xf0000, 0x100000, 0x103000):
    v = bytearray(stock_elf)
    end_file = blob_file_start + k
    # blob bytes from rtb
    v[blob_file_start:min(end_file, blob_end)] = rtb_elf[blob_file_start:min(end_file, blob_end)]
    # zero the rest of the original blob region (stock already zeros there)
    # trampoline: keep at blob_file_start + k aligned? skip trampoline (hook reverted)
    # set phdr filesz to cover up to end of used region, page align? keep simple:
    new_fsz = (end_file - off0)
    struct.pack_into("<Q", v, ph0 + 32, new_fsz)
    struct.pack_into("<Q", v, ph0 + 40, new_fsz)
    # hook stays stock (reverted by starting from stock_elf)
    sz = stream_size(v)
    print(f"k={k:#x}: phdr_fsz={new_fsz:#x} stream={sz:#x} fits_slot={sz <= PL_SLOT}")
