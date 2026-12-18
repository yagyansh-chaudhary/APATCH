#!/usr/bin/env python3 -I
# Build rtB-fit.bzImage: take the rtB payload (decompressed ELF that rtB ships),
# recompress with the tightest gzip-compatible codec (libdeflate -12, zopfli),
# and if it still exceeds the ORIGINAL slot, keep the ORIGINAL payload slot
# (stock payload_length) by writing the tighter stream and padding to slot;
# the FILE stays at the original size and every header field stays stock.
# Usage: python3 -I make_fit.py <stock.bz> <rtB.bz> <out.bz> [backend]
import struct, zlib, subprocess, os, sys, tempfile

stock_path, rtB_path, out_path = sys.argv[1:4]
backend = sys.argv[4] if len(sys.argv) > 4 else "libdeflate"

def load(path):
    bz = open(path, "rb").read()
    setup = bz[0x1f1] or 4
    ps = (setup + 1) * 512
    poff = struct.unpack_from("<H", bz, 0x248)[0]
    plen = struct.unpack_from("<I", bz, 0x24c)[0]
    start = ps + poff
    d = zlib.decompressobj(16 + zlib.MAX_WBITS)
    elf = d.decompress(bz[start:start+plen]) + d.flush()
    return bz, start, plen, elf

sbz, sstart, slen, self_ = load(stock_path)
rbz, rstart, rlen, relf = load(rtB_path)
assert sstart == rstart, "payload_start differs"
slot = slen  # original payload slot = 0xe978ae
print("stock slot=%#x  rtB stream=%#x  rtB elf=%#x  stock elf=%#x" % (slot, rlen, len(relf), len(self_)))
assert relf != self_, "rtB payload is identical to stock?!"

d = tempfile.mkdtemp(prefix="mkfit-")
inp = os.path.join(d, "in"); outp = os.path.join(d, "out")
open(inp, "wb").write(relf)
cmds = {
  "gzip": ["gzip", "-9", "-n", "-c", inp],
  "libdeflate": ["libdeflate-gzip", "-12", "-c", inp],
  "zopfli": ["zopfli", "--gzip", "-c", "-i15", inp],
}
cmd = cmds[backend]
r = subprocess.run(cmd, stdout=open(outp, "wb"), stderr=subprocess.DEVNULL)
assert r.returncode == 0, "compressor failed"
comp = open(outp, "rb").read()
print("backend=%s -> %#x (%d)" % (backend, len(comp), len(comp)))

fits_slot = len(comp) <= slot
print("fits original slot: %s (need <= %#x)" % (fits_slot, slot))

out = bytearray(sbz)  # start from STOCK image: file size and all header fields stock
if fits_slot:
    # write tighter stream, pad with zeros to the original slot, keep payload_length stock
    out[sstart:sstart+slot] = comp + b"\x00" * (slot - len(comp))
    new_plen = slot
else:
    # does not fit the slot: grow into the file tail slack but keep the FILE
    # at the original size if possible (slot + slack >= comp)
    slack = len(sbz) - (sstart + slot)
    print("file tail slack=%#x" % slack)
    assert len(comp) <= slot + slack, "does not even fit slot+slack"
    out[sstart:sstart+len(comp)] = comp
    new_plen = len(comp)
    # file size unchanged; only payload_length grows (within file)
struct.pack_into("<I", out, 0x24c, new_plen)
# init_size: keep STOCK value (0x2a4a000) -- HCS accepted stock init_size and
# rejected a modified one (VM_E_INVALID_STATE when patched back differently);
# with the file at original size, init_size semantics of the stock image hold.
open(out_path, "wb").write(bytes(out))
print("wrote %s size=%#x payload_length=%#x init_size=%#x (stock init_size=%#x)" % (
    out_path, len(out), new_plen, struct.unpack_from("<I", out, 0x260)[0], struct.unpack_from("<I", sbz, 0x260)[0]))
