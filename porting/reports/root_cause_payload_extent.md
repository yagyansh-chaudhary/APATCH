# Root cause: x86_64 repack destroys fixed-offset tail bytes

## Measured facts (host-kernel.bzImage, 17062280 = 0x1045988 bytes)

This is a signed EFI **zboot** image (PE at 0x40, ImageBase 0), which is ALSO a
valid legacy bzImage (setup header at 0x1f0; QEMU uses the LEGACY path --
proven by zeroing both the setup entry and PE entry: still boots).

PE sections (headers at 0x40+4+20+0xa0 = 0xf8):
  .text  vsize=0x103f000  vaddr=0x5000    rawsize=0x103f000 rawptr=0x5000
  .data  vsize=0x6d000    vaddr=0x1044000 rawsize=0x1200   rawptr=0x1044000

Legacy bzImage fields:
  setup_sects @0x1f1 = 39   -> protected mode starts 0x5000
  payload_offset @0x248 = 0x2cc     (RELATIVE to 0x5000)
  payload_length @0x24c = 0x10077d9
  => payload stream at 0x52cc .. 0x100caa5
  syssize @0x1f4 = 16416 (stale/small; does NOT bound the payload)

Bytes AFTER the payload stream, inside .text, are REAL and REQUIRED:
  0x100caa5 .. 0x1044000  = 0x3755B  (0x49828 bytes)  <- EFI stub code + strings
  0x1044000 .. 0x1045200  = 0x1200                     <- .data raw
  0x1045200 .. 0x1045988  = 0x788                      <- PKCS#7 SecureBoot cert table

## Experiments (all with the SAME host-patched4 content, only slicing differs)

| variant | what | size | boots |
|---|---|---|---|
| stock unmodified | - | 0x1045988 | YES (29273 B log) |
| stock payload replaced by `zstd --ultra -22` of stock vmlinux | in-place, same len | 0x1045988 | YES |
| + append 0xc2a4 junk at EOF (V2) | in-place, file grows | 0x1051c2c | YES |
| insert 0xc2a4 zeros after payload (V1) | SHIFTS tail | 0x1051c2c | NO (0 bytes) |
| truncate at payload end (V3) | removes tail | 0x100caa5 | NO (0 bytes) |
| zero first 1KB of tail | | 0x1045988 | NO |
| zero exactly 0x50c0 of tail | | 0x1045988 | NO |
| host-patched4 (current code) | payload 0xC2A4 LONGER -> overwrites tail | 0x1045988 | NO |

Conclusion: the patched payload is 0x1013a7d (49828 / 0xC2A4 too long) and
clobbers 0xC2A4 bytes of the required EFI-stub code at 0x100caa5.
`zstd` cannot shrink it enough: --ultra -22, --long=31, --long=27 all give
0x1013a7d. The vmlinux grew because patch_x86 extended LOAD0 p_filesz
0x2842444 -> 0x287b868 (+0x393A4) to cover the blob in the FILE GAP
(0x2a42444..0x2c00000), which is mostly zeros and inflates the stream.

## FIX DIRECTION (must be implemented together)

Option A (preferred): make the payload SMALLER so it fits the original
payload_length exactly.
  1. Strip the kpimg blob (234376 = 0x39388 B) from the compressed region:
     place the blob OUTSIDE the compressed payload (e.g. in the bzImage file
     tail slack past .text raw start... but tail is used by .data + cert).
     Cleaner: keep it inside LOAD0's gap BUT avoid extending p_filesz over
     the zero gap. Instead compress only the bytes that are non-zero, or
     split into two streams (not possible: kernel has one decompressor).
  2. Reduce the blob: 234376 B is large for a runtime stub. If it can be
     trimmed to <= ~40 KB, the payload fits comfortably.
  3. Alternatively compress with a dictionary / better filters.

Option B: grow the file (V2 proves growth is FINE) and place the LONGER
payload in place, keeping the tail INTACT by appending the displaced tail
bytes after the longer payload. i.e. new file = setup + longer payload +
[full original tail]. File size grows by delta. This is exactly what V2
does with junk; replace the junk with the REAL tail bytes. This was tried
(t_r3) but failed -- needs verification that the tail bytes are byte-exact
and that the PE .text rawsize / payload_length are updated consistently.

Option C: place the kpimg blob + trampoline into a region that does NOT
increase the compressed size: e.g. reuse the stock payload's own slack
(0x38ee3 bytes after EOF-relative... no, that's tail code).

## ACCEPTANCE
`qemu_boot.sh host-patchedN.bzImage log 40` -> "Linux version" + "KP x86":
entry reached (pre-validation)" in the serial log, and a supercall returning
0x11581158.

## FINAL ISOLATION (experimental, all on host-kernel.bzImage)

`payload_length` @0x24c is IGNORED by the loader: setting it to 2x (0x200efb2)
still boots. What actually matters is the CONTENT of `.text` raw region
[0x5000, 0x1044000): the payload occupies 0x52cc..0x100caa5 and the bytes
after it are EFI-stub code + strings + .data raw + PKCS#7 cert table that must
remain byte-exact at their fixed file offsets.

| variant | result |
|---|---|
| append junk past EOF (payload untouched, tail untouched) | BOOTS |
| stock stream, junk over tail[0:0xc2a4] | DIES |
| stock stream + insert 0x100 zeros at payload end | DIES |
| stock stream + longer valid stream, tail re-appended, all headers updated | DIES |
| longer (0x101aac8) valid stock stream, tail preserved, no header changes | DIES |

=> The compressed payload stream MUST be <= 0x10077d9 bytes and MUST start at
0x52cc. Any longer stream overruns the EFI-stub code inside `.text` and boot
dies before the serial console is initialised (zero-byte log).

Current patched payload = 0x1013a7d bytes -> 0xC2A4 bytes too long.
`zstd --ultra -22/-21/--long` all produce exactly 0x1013a7d (cannot compress
harder). So the 0xC2A4 must be removed from the input, not the stream.

## WHY the input grew (the real bug to fix)

`patch_x86()` extends the executable PT_LOAD's `p_filesz`/`p_memsz` from
0x2842444 by `extended_size` (+0x393A4) to cover blob + trampoline in the file
gap [0x2a42444, 0x2c00000). That gap is mostly zeros (proven: stock gap is
100% zero), and zstd then spends ~0xC2A4 encoding the newly-nonzero region
that reaches LOAD1's p_offset 0x2c00000.

Two candidate fixes (to be explored by subagents):
  FIX-1: do NOT extend p_filesz over the zero gap. Keep the blob bytes in the
         file gap but leave p_filesz at the original value, and make the boot
         decompressor fetch them by another means (e.g. place the blob inside
         the existing p_memsz/p_filesz region by reusing in-segment slack, or
         a PT_LOAD-independent entry the runtime can locate). This keeps the
         compressed stream the same size as stock.
  FIX-2: shrink the blob so blob + trampoline fits in a run of real (already
         compressed) content, or reduce kpimg to the minimal runtime set.
  FIX-3: if the stream must grow, move the EFI-stub code tail forward by the
         same delta AND update its internal absolute references (fragile; the
         stub is position-dependent). Not recommended.

Correct acceptance criterion: after patching,
  len(zstd_stream) <= orig payload_length (0x10077d9)
AND the bytes at [orig_payload_end, EOF) are byte-identical to stock.
