#!/usr/bin/env python3
import sys, struct
data = open(sys.argv[1], "rb").read()
for off in range(0x1807ff0, 0x1808030, 4):
    v = struct.unpack_from("<i", data, off)[0]
    print(hex(off), hex(v & 0xffffffff))
print("hex:", data[0x1807ff0:0x1808030].hex())
