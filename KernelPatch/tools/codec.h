/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * Shared payload-codec helpers for x86 bzImages (x86_64 and x86_32).
 *
 * The kernel's boot decompressor picks its codec from the payload magic, so
 * kptools must detect the same set the kernel can be built with:
 *   gzip (1f 8b), zstd (28 b5 2f fd), xz (fd 37 7a 58 5a 00),
 *   lz4 frame (04 22 4d 18), lz4 legacy (02 21 4c 18),
 *   lzma alone (5d 00 00), bzip2 (42 5a 68 "BZh").
 * Decompression uses the bundled lib/bz2, lib/lz4, lib/xz code plus zlib and
 * libzstd (both already linked).  Repack uses the codec of the stock payload
 * (see codec_repack_payload()) so the target kernel's decompressor accepts it.
 */

#ifndef _KP_TOOL_CODEC_H_
#define _KP_TOOL_CODEC_H_

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* Codec ids returned by payload_codec_detect(). */
enum payload_codec {
    PAYLOAD_CODEC_NONE = 0,
    PAYLOAD_CODEC_GZIP,
    PAYLOAD_CODEC_ZSTD,
    PAYLOAD_CODEC_XZ,
    PAYLOAD_CODEC_LZ4_FRAME,
    PAYLOAD_CODEC_LZ4_LEGACY,
    PAYLOAD_CODEC_LZMA,
    PAYLOAD_CODEC_BZIP2,
};

/* File-offset magics, byte-wise as they appear in the bzImage. */
#define KP_MAGIC_GZIP      "\x1f\x8b\x08"
#define KP_MAGIC_ZSTD      "\x28\xb5\x2f\xfd"
#define KP_MAGIC_XZ        "\xfd\x37\x7a\x58\x5a"
#define KP_MAGIC_LZ4_FRAME "\x04\x22\x4d\x18"
#define KP_MAGIC_LZ4_LEGACY "\x02\x21\x4c\x18"
#define KP_MAGIC_LZMA      "\x5d\x00\x00"
#define KP_MAGIC_BZIP2     "BZh"

/* Window scanned after the protected-mode start for a payload magic when the
   header's payload_offset looks wrong. */
#define KP_PAYLOAD_SCAN_WINDOW (64 * 1024)

/* Detect the codec of a payload buffer from its leading magic bytes.
   Returns PAYLOAD_CODEC_NONE when nothing matches. */
enum payload_codec payload_codec_detect(const uint8_t *p, size_t avail);

/* Human-readable codec name ("gzip", "zstd", "xz", "lz4", "lz4-legacy",
   "lzma", "bzip2") or NULL when unknown. */
const char *payload_codec_name(const uint8_t *p, size_t avail);

/* Decompress a payload with the codec selected by its magic.  On success
   returns 0 and stores a malloc'd buffer in *out / *out_size.  Returns -1 for
   an unknown magic or a failed decode. */
int payload_decompress(const uint8_t *src, size_t src_size, char **out, size_t *out_size);

/* Scan [start, start+window) of a bzImage buffer for a known payload magic.
   Returns the file offset found, or 0 when none. */
size_t payload_magic_scan(const uint8_t *bz, size_t bz_size, size_t start, size_t window);

/* Repack the (patched) ELF payload into a compressed stream using `codec`, the
   codec the stock bzImage payload used, so the target kernel's decompressor
   accepts the repacked image.
   `max_size` is the largest stream allowed (the original payload slot plus
   any tail slack); `padded` selects zero-padding the stream up to `max_size`
   (needed for the fixed payload_length slot on HCS-strict hosts; harmless for
   codecs whose decoders ignore trailing bytes).
   On success returns 0 with the malloc'd stream in *out / *out_size and a
   static backend name in *backend_out (may be NULL).  Returns -1 when no
   codec could fit the slot. */
int codec_repack_payload(enum payload_codec codec, const uint8_t *src, size_t src_size,
                         size_t max_size, bool padded, char **out, size_t *out_size,
                         const char **backend_out);

/* True when `codec` is one kptools can both detect and repack. */
bool payload_codec_supported(enum payload_codec codec);

#endif /* _KP_TOOL_CODEC_H_ */
