#!/usr/bin/env python3
# hdr_diff_console.py - full field-by-field comparison of two same-size bzImages.
# Usage: python -I hdr_diff_console.py STOCK PATCHED
import sys, struct

stock_path, patched_path = sys.argv[1], sys.argv[2]
a = open(stock_path, "rb").read()
b = open(patched_path, "rb").read()
print(f"stock   {stock_path}  size={len(a)}")
print(f"patched {patched_path}  size={len(b)}")
assert len(a) == len(b), "sizes differ"

# ---- differing byte ranges ----
ranges = []
start = None
for i in range(len(a)):
    if a[i] != b[i]:
        if start is None:
            start = i
    else:
        if start is not None:
            ranges.append((start, i))
            start = None
if start is not None:
    ranges.append((start, len(a)))
# merge ranges closer than 16 bytes
merged = []
for s, e in ranges:
    if merged and s - merged[-1][1] <= 16:
        merged[-1] = (merged[-1][0], e)
    else:
        merged.append((s, e))
print(f"\n== differing byte ranges: {len(ranges)} raw, {len(merged)} merged (gap<=16) ==")
for s, e in merged[:60]:
    print(f"  0x{s:06x} - 0x{e:06x}  ({e-s} bytes)")
if len(merged) > 60:
    print(f"  ... {len(merged)-60} more ranges")
    for s, e in merged[-5:]:
        print(f"  0x{s:06x} - 0x{e:06x}  ({e-s} bytes)")

# ---- setup header fields (linux x86 boot protocol) ----
def u8(d, o):  return d[o]
def u16(d, o): return struct.unpack_from("<H", d, o)[0]
def u32(d, o): return struct.unpack_from("<I", d, o)[0]
def u64(d, o): return struct.unpack_from("<Q", d, o)[0]

FIELDS = [
    (0x000, 0x1f1, "boot_code[0x000-0x1f1)", "raw"),
    (0x1f1, 1,     "setup_sects", "u8"),
    (0x1f2, 4,     "syssize (paragraphs)", "u32"),
    (0x1f6, 2,     "swap_dev", "u16"),
    (0x1f8, 2,     "ram_size", "u16"),
    (0x1fa, 2,     "vid_mode", "u16"),
    (0x1fc, 2,     "root_dev", "u16"),
    (0x1fe, 2,     "boot_flag", "u16"),
    (0x200, 2,     "jump", "u16"),
    (0x202, 4,     "magic (HdrS)", "raw"),
    (0x206, 2,     "version", "u16"),
    (0x208, 4,     "realmode_swtch", "u32"),
    (0x20c, 2,     "start_sys_seg", "u16"),
    (0x20e, 2,     "kernel_version", "u16"),
    (0x210, 1,     "type_of_loader", "u8"),
    (0x211, 1,     "loadflags", "u8"),
    (0x212, 2,     "setup_move_size", "u16"),
    (0x214, 4,     "code32_start", "u32"),
    (0x218, 4,     "ramdisk_image", "u32"),
    (0x21c, 4,     "ramdisk_size", "u32"),
    (0x220, 4,     "bootsect_kludge", "u32"),
    (0x224, 2,     "heap_end_ptr", "u16"),
    (0x226, 1,     "ext_loader_ver", "u8"),
    (0x227, 1,     "ext_loader_type", "u8"),
    (0x228, 4,     "cmd_line_ptr", "u32"),
    (0x22c, 4,     "initrd_addr_max", "u32"),
    (0x230, 4,     "kernel_alignment", "u32"),
    (0x234, 1,     "relocatable_kernel", "u8"),
    (0x235, 1,     "min_alignment", "u8"),
    (0x236, 2,     "xloadflags", "u16"),
    (0x238, 4,     "cmdline_size", "u32"),
    (0x23c, 4,     "hardware_subarch", "u32"),
    (0x240, 8,     "hardware_subarch_data", "u64"),
    (0x248, 4,     "payload_offset", "u32"),
    (0x24c, 4,     "payload_length", "u32"),
    (0x250, 8,     "setup_data", "u64"),
    (0x258, 8,     "pref_address", "u64"),
    (0x260, 4,     "init_size", "u32"),
    (0x264, 4,     "handover_offset", "u32"),
    (0x268, 4,     "kernel_info_offset", "u32"),
]

def get(d, off, ln, kind):
    if kind == "u8":  return u8(d, off)
    if kind == "u16": return u16(d, off)
    if kind == "u32": return u32(d, off)
    if kind == "u64": return u64(d, off)
    return d[off:off+ln].hex()

print("\n== setup header field comparison ==")
print(f"{'offset':>8} {'size':>4} {'field':<28} {'stock':<20} {'patched':<20} same?")
diffs = []
for off, ln, name, kind in FIELDS:
    va, vb = get(a, off, ln, kind), get(b, off, ln, kind)
    same = (va == vb)
    if not same:
        diffs.append(name)
    vs = str(va) if len(str(va)) <= 18 else str(va)[:15] + "..."
    ws = str(vb) if len(str(vb)) <= 18 else str(vb)[:15] + "..."
    print(f"0x{off:06x} {ln:>4} {name:<28} {vs:<20} {ws:<20} {'SAME' if same else 'DIFF'}")
print(f"\nDIFFERING FIELDS: {diffs if diffs else 'NONE'}")

# ---- derived layout (payload_offset is RELATIVE to end of setup header) ----
def payload_span(d):
    sects = u8(d, 0x1f1)
    setup_bytes = (sects + 1) * 512
    po = setup_bytes + u32(d, 0x248)
    pl = u32(d, 0x24c)
    return setup_bytes, po, pl

for label, d in (("stock", a), ("patched", b)):
    setup_bytes, po, pl = payload_span(d)
    end = po + pl
    print(f"\n[{label}] setup_sects={u8(d,0x1f1)} -> setup header ends 0x{setup_bytes:x}; "
          f"payload_offset_field=0x{u32(d,0x248):x} -> payload file offset 0x{po:x}; "
          f"payload_length=0x{pl:x}; payload_end=0x{end:x}; "
          f"file_size=0x{len(d):x}; trailer_after_payload=0x{len(d)-end:x} bytes")
    print(f"[{label}] first 8 bytes at payload: {d[po:po+8].hex()}")
    gap = d[setup_bytes:po]
    print(f"[{label}] gap 0x{setup_bytes:x}-0x{po:x} ({po-setup_bytes} B): all-zero={all(x==0 for x in gap)} head={gap[:16].hex()}")
    trailer = d[end:]
    print(f"[{label}] trailer 0x{end:x}-end ({len(trailer)} B): all-zero={all(x==0 for x in trailer)} head={trailer[:16].hex()} tail={trailer[-16:].hex()}")
    # is the trailer identical between the two files?
print(f"\ntrailer identical stock vs patched: {a[payload_span(a)[1]+payload_span(a)[2]:] == b[payload_span(b)[1]+payload_span(b)[2]:]}")
print(f"setup header+gap (0x0-0x{0x42c4:x}) identical: {a[:0x42c4] == b[:0x42c4]}")

# ---- compression format of payload ----
import gzip, io
for label, d in (("stock", a), ("patched", b)):
    _, po, pl = payload_span(d)
    raw = d[po:po+pl]
    flg = raw[3]
    print(f"\n[{label}] payload gzip header: magic={raw[:2].hex()} cm={raw[2]} flg={flg:02x} mtime={raw[4:8].hex()} xfl={raw[8]:02x} os={raw[9]:02x}")
    try:
        dec = gzip.decompress(raw)
        print(f"[{label}] gzip decompress OK: {len(dec)} bytes, head={dec[:8].hex()}")
    except Exception as e:
        print(f"[{label}] gzip decompress FAILED: {e}")
