#!/usr/bin/env python3 -I
# Probe the Ubuntu 7.3.0 zstd vmlinux ELF for the exact kallsyms layout.
# flat = file - 0x200000 (first PT_LOAD: file 0x200000, vaddr 0xffffffff81000000, paddr 0x1000000)
import struct, sys
base = "/mnt/c/Users/user/Desktop/apatch/APATCH PORT/porting/build/boottest/"
data = open(base + "vmlinux-zstd.elf", "rb").read()
print("elf size", hex(len(data)))
FLAT = 0x200000
def flat(foff): return foff - FLAT
def foff(flat): return flat + FLAT

# token_table / token_index from kptools log (flat): tt=0x01dbfe08, ti=0x01dc01c0
tt = foff(0x01dbfe08); ti = foff(0x01dc01c0)
idx = [struct.unpack_from("<H", data, ti + 2*k)[0] for k in range(256)]
print("token_index[:8]", idx[:8], "idx[255]", idx[255], "monotonic:", all(idx[k] < idx[k+1] for k in range(255)))
# token_table start = ti - idx[255] - len(last token) - 1? tt should equal ti - (idx[255] + len(tok255)+1)
# verify tt matches: walk tokens from tt
tokens = []
tp = tt
for k in range(256):
    e = data.index(b"\x00", tp)
    tokens.append(data[tp:e].decode("latin1"))
    tp = e + 1
print("tokens end at", hex(flat(tp)), "ti flat", hex(flat(ti)), "match:", tp == ti)
print("first tokens:", tokens[:6])

# markers flat 0x01dbede4 count 0x40a (elem 4? 8?)  markers range [0x1dbede4, 0x1dbfe10) => (0x1dbfe10-0x1dbede4)=0x102c = 4140 = 0x40a*4 => elem_size 4
mk = foff(0x01dbede4); mcount = 0x40a
markers = [struct.unpack_from("<I", data, mk + 4*k)[0] for k in range(mcount)]
print("markers[:5]", [hex(m) for m in markers[:5]], "last", hex(markers[-1]))
names_flat = 0x01a0147c
names = foff(names_flat)
print("names flat", hex(names_flat), "markers - last_marker =", hex(flat(mk) - markers[-1]))

def decomp(p):
    ln = data[p]; p += 1
    if ln > 0x7F:
        ln = (ln & 0x7F) | (data[p] << 7); p += 1
    out = ""
    for k in range(ln):
        t = tokens[data[p + k]]
        out += t[0] if (k == 0 and t) else t
    return out, p + ln

# walk names from names_flat to markers
p = names
syms = []
while p < mk:
    s, p = decomp(p)
    syms.append(s)
print("num syms walked:", len(syms), "end flat:", hex(flat(p)), "== markers flat?", flat(p) == flat(mk))
for want in ("linux_banner", "start_kernel", "rest_init", "kallsyms_lookup_name", "printk", "_text", "_stext", "__fentry__", "panic"):
    hits = [i for i, s in enumerate(syms) if s == want]
    if hits:
        print(want, "idx", [hex(h) for h in hits[:3]])
    else:
        near = [i for i, s in enumerate(syms) if want in s][:3]
        print(want, "NOT exact; near:", [(i, syms[i]) for i in near])
