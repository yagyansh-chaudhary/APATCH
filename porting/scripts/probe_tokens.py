#!/usr/bin/env python3
import sys, re, struct
data = open(sys.argv[1], "rb").read()
for m in re.finditer(rb"\x07traceit", data):
    print("len-prefixed traceit at", hex(m.start() - 1))
for m in re.finditer(rb"\x03int_", data):
    print("int_ at", hex(m.start() - 1))
