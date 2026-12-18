#!/usr/bin/env python3
# Determine the exact CRC32 formula the kernel build tool uses for bzImage
# by comparing candidates against the original WSL2 kernel's stored CRC.
import zlib, struct

path = "/mnt/c/Users/user/Desktop/APATCH PORT/porting/build/wsl-kernel.bzImage"
data = open(path, "rb").read()
stored = struct.unpack("<I", data[-4:])[0]
print(f"file size: {len(data)} (0x{len(data):x})")
print(f"stored last-4-bytes (LE): 0x{stored:08x}")

body = data[:-4]
setup_sects = data[0x1f1]
if setup_sects == 0:
    setup_sects = 4
setup_end = (setup_sects + 1) * 512
print(f"setup_sects: {setup_sects}, setup_end: {setup_end}")

def crc_raw_init0_nofinal(buf):
    # raw CRC with init 0 and no final xor == zlib.crc32(buf, 0xffffffff) ^ 0xffffffff
    return zlib.crc32(buf, 0xffffffff) ^ 0xFFFFFFFF

def crc_raw_initF_nofinal(buf):
    # raw CRC with init 0xffffffff and no final xor == ~zlib.crc32(buf)
    return (~zlib.crc32(buf)) & 0xFFFFFFFF

candidates = {
    "std_crc32(body)": zlib.crc32(body) & 0xFFFFFFFF,
    "~std_crc32(body)": (~zlib.crc32(body)) & 0xFFFFFFFF,
    "raw_init0_nofinal(body)": crc_raw_init0_nofinal(body),
    "raw_initF_nofinal(body)": crc_raw_initF_nofinal(body),
    "std_crc32(whole)": zlib.crc32(data) & 0xFFFFFFFF,
    "~std_crc32(whole)": (~zlib.crc32(data)) & 0xFFFFFFFF,
    "raw_init0_nofinal(whole)": crc_raw_init0_nofinal(data),
    "raw_initF_nofinal(whole)": crc_raw_initF_nofinal(data),
    "std_crc32(from setup_end)": zlib.crc32(body[setup_end:]) & 0xFFFFFFFF,
    "~std_crc32(from setup_end)": (~zlib.crc32(body[setup_end:])) & 0xFFFFFFFF,
    "raw_init0_nofinal(from setup_end)": crc_raw_init0_nofinal(body[setup_end:]),
    "raw_initF_nofinal(from setup_end)": crc_raw_initF_nofinal(body[setup_end:]),
}

match = None
for name, val in candidates.items():
    mark = " <== MATCH" if val == stored else ""
    print(f"{name:32s} = 0x{val:08x}{mark}")
    if val == stored:
        match = name
print()
print("MATCH:", match if match else "NONE")
