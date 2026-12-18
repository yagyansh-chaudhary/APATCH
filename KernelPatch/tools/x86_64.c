/* SPDX-License-Identifier: GPL-2.0-or-later */

#define _GNU_SOURCE
#include "x86_64.h"

#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <zlib.h>
#include <zstd.h>

#include "lib/bz2/bzlib.h"
#include "lib/lz4/lz4.h"
#include "lib/lz4/lz4frame.h"
#include "lib/xz/xz.h"

#include "common.h"
#include "elf/elf.h"
#include "kallsym.h"
#include "patch.h"
#include "preset.h"
#include "symbol.h"

#define X86_BOOT_FLAG_OFFSET 0x1fe
#define X86_SETUP_SECTS_OFFSET 0x1f1
#define X86_HEADER_MAGIC_OFFSET 0x202
#define X86_PAYLOAD_OFFSET_OFFSET 0x248
#define X86_PAYLOAD_LENGTH_OFFSET 0x24c
#define X86_SYSSIZE_OFFSET 0x1f4
/* setup_header.kernel_alignment (0x230): alignment unit for the protected-mode
   image placement; init_size is computed with it. */
#define X86_KERNEL_ALIGNMENT_OFFSET 0x230
/* setup_header.init_size (0x260): total protected-mode image size in bytes,
   i.e. how much RAM the level-0 decompressor must reserve for the extracted
   vmlinux (plus its own overhead).  write_x86_bzimage() recomputes it for the
   NEW decompressed image: init_size = ALIGN(flat image span + 2 MiB of
   decompressor slack, kernel_alignment), which reproduces the stock value
   exactly for the unmodified image on every kernel measured (see
   porting/reports/repack_header_fix.md). */
#define X86_INIT_SIZE_OFFSET 0x260
/* Slack the x86 boot decompressor needs on top of the extracted image.  The
   decompressor runs below the image and uses this as headroom; 2 MiB matches
   what stock build tools reserve (measured: init_size - flat span is 0 on
   i386 builds and ~0x4bd000-0x4cb000 on 64-bit distro builds, i.e. >= 2 MiB
   once aligned up to kernel_alignment). */
#define X86_INIT_SIZE_SLACK 0x200000

/* Known compressed-payload magics (as they appear byte-wise in the file).
   Used both to identify the codec of the payload at payload_start and to
   scan for the payload when the header's payload_offset looks wrong. */
#define KP_MAGIC_GZIP    "\x1f\x8b\x08"          /* 1f 8b 08 */
#define KP_MAGIC_ZSTD    "\x28\xb5\x2f\xfd"      /* 28 b5 2f fd */
#define KP_MAGIC_XZ      "\xfd\x37\x7a\x58\x5a"  /* fd 37 7a 58 5a 00 */
#define KP_MAGIC_LZ4     "\x04\x22\x4d\x18"      /* 04 22 4d 18 (frame format) */
#define KP_MAGIC_LZ4L    "\x02\x21\x4c\x18"      /* 02 21 4c 18 (legacy format) */
#define KP_MAGIC_LZMA    "\x5d\x00\x00"          /* lzma_alone header 5d 00 00 */
#define KP_MAGIC_BZIP2   "BZh"                   /* 42 5a 68 */
/* How far past protected_start to scan for a known magic when the header
   payload_offset does not point at one.  The compressed kernel payload
   always starts within the first 64 KiB of the protected-mode image. */
#define KP_PAYLOAD_SCAN_WINDOW (64 * 1024)

/* Five-byte ftrace NOP at start_kernel, replaced by a call rel32. */
#define CALL_PATCH_SIZE 5
/* Eight-byte trampoline:
       push rax                     ; 1
       call rel32 <kpimg entry>     ; 5
       pop rax                      ; 1
       ret                          ; 1
   Everything is an intra-image rel32, so the patch survives KASLR
   (CONFIG_RANDOMIZE_BASE=y) where an absolute movabs VA would point at the
   pre-relocation address and crash at start_kernel.

   The displaced five bytes are DELIBERATELY NOT replayed.  Boot-verified
   against Ubuntu 7.0.0-42-generic (#42~24.04.1) on 2026-11-10: replaying the
   displaced `call __fentry__` from the trampoline HANGS the guest (zero bytes
   of serial output, no earlyprintk), because __fentry__ on that image is
   `9 x nop; jmp <fentry_tail>` and the jmp target (flat 0x16ae230) lands
   inside whichever zero hole the kpimg occupies, so executing __fentry__
   runs kpimg bytes as its exit stub.  Skipping it is safe: this __fentry__
   is the ftrace fentry stub whose only effect is a local `ret`, so dropping
   it costs ftrace entry accounting on start_kernel and nothing else.  A
   13-byte trampoline padded with NOPs boots fine, so the failure is the
   replay itself, not the size.  Replaying was re-enabled and then reverted
   after those tests; see git history on this file.  */
#define TRAMPOLINE_SIZE 8

/* Versioned metadata for a separately added PT_LOAD. It lives in the fixed
   setup.additional[] capacity, so the serialized preset ABI does not change. */
#define X86_NEW_LOAD_META_MAGIC "XPLOAD1"
typedef struct
{
    char magic[8];
    uint64_t original_phnum;
    uint64_t original_flat_size;
    uint64_t original_elf_size;
    uint64_t original_init_size;
    uint64_t file_offset;
    uint64_t file_size;
    uint64_t segment_index;
} x86_new_load_meta_t;

static const uint8_t ftrace_nop[CALL_PATCH_SIZE] = { 0x0f, 0x1f, 0x44, 0x00, 0x00 };
static const uint8_t endbr64[4] = { 0xf3, 0x0f, 0x1e, 0xfa };

static uint16_t get_le16(const void *ptr)
{
    const uint8_t *p = ptr;
    return (uint16_t)p[0] | (uint16_t)p[1] << 8;
}

static uint32_t get_le32(const void *ptr)
{
    const uint8_t *p = ptr;
    return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24;
}

static void put_le32(void *ptr, uint32_t value)
{
    uint8_t *p = ptr;
    p[0] = value;
    p[1] = value >> 8;
    p[2] = value >> 16;
    p[3] = value >> 24;
}

/* True when the five bytes at call_site_offset decode as "call __fentry__"
   with __fentry__ resolved through kallsyms.  __fentry__ is a no-op that
   returns immediately while ftrace is disabled, so redirecting this call to
   the kpimg trampoline (which also returns at once) preserves semantics.
   Kernels without CONFIG_FUNCTION_TRACER (WSL2, many vendor/distro builds)
   use this classic -pg entry call instead of a five-byte ftrace NOP. */
static bool is_fentry_call_site(kallsym_t *kallsym, const uint8_t *flat, uint64_t call_site_offset)
{
    static const char fentry_name[] = "__fentry__";
    int32_t fentry_offset = get_symbol_offset(kallsym, (char *)flat, fentry_name);
    if (fentry_offset < 0) return false;
    if (flat[call_site_offset] != 0xe8) return false;
    int32_t rel = (int32_t)get_le32(flat + call_site_offset + 1);
    int64_t target = (int64_t)call_site_offset + 5 + rel;
    return target == (int64_t)fentry_offset;
}

/* Find a five-byte slot at the beginning of start_kernel that can safely be
   overwritten with a call rel32 to the trampoline:
     offset 0:  five-byte ftrace NOP  (-fpatchable-function-entry, no IBT)
     offset 0:  endbr64, then the NOP at +4  (CONFIG_X86_KERNEL_IBT=y)
     offset 0:  endbr64, then "call __fentry__" at +4  (no FUNCTION_TRACER)
     offset 0:  "call __fentry__"  (classic -pg entry, no IBT)
   Returns 0 and fills *hook_offset on success, -1 when nothing matches. */
static int find_x86_hook_site(kallsym_t *kallsym, uint8_t *flat, uint64_t flat_size, uint64_t start_kernel_offset,
                              uint64_t *hook_offset)
{
    if (start_kernel_offset + 16 > flat_size) return -1;
    uint8_t *code = flat + start_kernel_offset;

    if (!memcmp(code, ftrace_nop, sizeof(ftrace_nop))) {
        *hook_offset = 0;
        return 0;
    }
    if (!memcmp(code, endbr64, sizeof(endbr64))) {
        if (!memcmp(code + 4, ftrace_nop, sizeof(ftrace_nop))) {
            *hook_offset = 4;
            return 0;
        }
        if (is_fentry_call_site(kallsym, flat, start_kernel_offset + 4)) {
            *hook_offset = 4;
            return 0;
        }
    }
    if (is_fentry_call_site(kallsym, flat, start_kernel_offset)) {
        *hook_offset = 0;
        return 0;
    }
    /* Last resort: a bare `e8` (call rel32) at the very start of start_kernel
     * -- the classic -pg __fentry__ call on kernels built without
     * CONFIG_FUNCTION_TRACER, and what Ubuntu 7.0.0-42-generic actually has.
     * The trampoline drops the displaced call rather than replaying it.  That
     * is safe here because the resolved target is __fentry__ (or an
     * equivalent fentry stub): nine NOPs and a jmp to a local `ret`, so the
     * only thing lost is ftrace entry accounting on start_kernel.  Replaying
     * it was tried and reverted -- see the TRAMPOLINE_SIZE comment for the
     * boot evidence.  is_fentry_call_site() above is tried first and resolves
     * this same case with the symbol name confirmed. */
    if (code[0] == 0xe8) {
        *hook_offset = 0;
        return 0;
    }
    /* IBT prologue (endbr64 + pushes, e.g. gcc -mrecord-mcount kernels with
     * CONFIG_X86_KERNEL_IBT but no ftrace NOP / __fentry__ call at entry):
     * scan instruction boundaries in [4, 68) for a 5-byte window that covers
     * only safe replayable instructions (push/pop/nop/endbr64/simple reg-reg
     * mov/xor/sub rsp,imm8) summing to exactly 5 bytes -- no control transfer
     * and no rip-relative operand, so the trampoline can replay them verbatim. */
    if (!memcmp(code, endbr64, sizeof(endbr64))) {
        for (uint64_t o = 4; o + 5 <= 68; o++) {
            uint64_t p = o, total = 0;
            int ok = 1;
            while (total < 5) {
                uint8_t b = code[p];
                size_t l = 0;
                if (p + 4 <= 68 && !memcmp(code + p, endbr64, 4)) l = 4;
                else if (b >= 0x50 && b <= 0x5f) l = 1;            /* push/pop r */
                else if (b == 0x90) l = 1;                          /* nop */
                else if (b == 0x41 && p + 1 < 68 && code[p + 1] >= 0x50 && code[p + 1] <= 0x5f) l = 2;
                else if ((b == 0x48 || b == 0x49 || b == 0x4c || b == 0x4d) && p + 3 < 68 &&
                         code[p + 1] == 0x83 && (code[p + 2] & 0xc0) == 0xc0) l = 4; /* add/sub reg,imm8 reg,reg form */
                else if ((b == 0x48 || b == 0x49 || b == 0x4c || b == 0x4d) && p + 2 < 68 &&
                         (code[p + 1] == 0x89 || code[p + 1] == 0x8b || code[p + 1] == 0x31 ||
                          code[p + 1] == 0x29 || code[p + 1] == 0x01) &&
                         (code[p + 2] & 0xc0) == 0xc0) l = 3;        /* mov/xor reg,reg */
                else { ok = 0; break; }                             /* unknown / unsafe */
                p += l; total += l;
                if (p > 68) { ok = 0; break; }
            }
            if (ok && total == 5) {
                *hook_offset = o;
                return 0;
            }
        }
    }
    return -1;
}

static int put_rel32(uint8_t *dst, uint8_t opcode, uint64_t source, uint64_t target)
{
    int64_t displacement = (int64_t)target - (int64_t)(source + 5);
    if (displacement < INT32_MIN || displacement > INT32_MAX) return -1;
    dst[0] = opcode;
    put_le32(dst + 1, (uint32_t)(int32_t)displacement);
    return 0;
}

bool is_x86_bzimage(const void *data, size_t size)
{
    const uint8_t *p = data;
    return size > X86_PAYLOAD_LENGTH_OFFSET + 4 && get_le16(p + X86_BOOT_FLAG_OFFSET) == 0xaa55 &&
           !memcmp(p + X86_HEADER_MAGIC_OFFSET, "HdrS", 4);
}

static int gzip_decompress(const uint8_t *src, size_t src_size, char **out, size_t *out_size)
{
    if (src_size < 4) return -1;

    z_stream stream = { 0 };
    if (inflateInit2(&stream, 15 + 16) != Z_OK) return -1;

    /* The gzip ISIZE trailer is unusable here: gzip_pad_to_size() appends zeros
       after the stream, so a repacked image has no valid ISIZE at src_size - 4.
       Grow the output buffer instead until inflate reports the end of stream. */
    size_t capacity = src_size * 4;
    if (capacity < (1u << 20)) capacity = 1u << 20;
    char *buffer = malloc(capacity);
    if (!buffer) {
        inflateEnd(&stream);
        return -1;
    }

    stream.next_in = (Bytef *)src;
    stream.avail_in = src_size > UINT_MAX ? UINT_MAX : (uInt)src_size;

    for (;;) {
        if (stream.total_out == capacity) {
            if (capacity > SIZE_MAX / 2) goto error;
            char *grown = realloc(buffer, capacity * 2);
            if (!grown) goto error;
            buffer = grown;
            capacity *= 2;
        }
        stream.next_out = (Bytef *)buffer + stream.total_out;
        size_t room = capacity - stream.total_out;
        stream.avail_out = room > UINT_MAX ? UINT_MAX : (uInt)room;

        int rc = inflate(&stream, Z_NO_FLUSH);
        if (rc == Z_STREAM_END) break;
        if (rc != Z_OK) {
            tools_loge("decompress x86 payload failed: %d\n", rc);
            goto error;
        }
        /* Z_OK with output room left means inflate ran out of input first. */
        if (stream.avail_out) {
            tools_loge("decompress x86 payload failed: truncated gzip stream\n");
            goto error;
        }
    }

    *out_size = stream.total_out;
    char *shrunk = realloc(buffer, stream.total_out ? stream.total_out : 1);
    *out = shrunk ? shrunk : buffer;
    inflateEnd(&stream);
    return 0;

error:
    free(buffer);
    inflateEnd(&stream);
    return -1;
}

static int zstd_decompress(const uint8_t *src, size_t src_size, char **out, size_t *out_size)
{
    if (src_size < 4) return -1;

    /* Check for ZSTD magic number (0x28B52FFD) - stored little-endian in file */
    if (src_size >= 4) {
        uint32_t magic = src[0] | (src[1] << 8) | (src[2] << 16) | (src[3] << 24);
        if (magic != 0xFD2FB528) {  // 0x28B52FFD stored little-endian
            tools_loge("zstd_decompress: Not ZSTD format, magic=0x%x\n", magic);
            return -1; /* Not ZSTD format */
        }
    }

    tools_logi("zstd_decompress: src_size=0x%zx\n", src_size);
    unsigned long long const rSize = ZSTD_getFrameContentSize(src, src_size);
    tools_logi("zstd_decompress: rSize=%llu\n", rSize);

    if (rSize == ZSTD_CONTENTSIZE_ERROR) {
        tools_loge("zstd_decompress: CONTENTSIZE_ERROR\n");
        return -1;
    }

    size_t buffer_size;
    if (rSize == ZSTD_CONTENTSIZE_UNKNOWN) {
        /* Use streaming decompression with a reasonable max size */
        buffer_size = src_size * 10;  // Assume max 10x expansion for kernel
        if (buffer_size < (64 * 1024 * 1024)) buffer_size = 64 * 1024 * 1024;  // At least 64MB
        if (buffer_size > (512 * 1024 * 1024)) buffer_size = 512 * 1024 * 1024;  // Cap at 512MB
    } else {
        buffer_size = (size_t)rSize;
    }

    tools_logi("zstd_decompress: buffer_size=0x%zx\n", buffer_size);

    char *buffer = malloc(buffer_size);
    if (!buffer) return -3;

    ZSTD_DStream *dstream = ZSTD_createDStream();
    if (!dstream) {
        free(buffer);
        return -4;
    }

    size_t const init_result = ZSTD_initDStream(dstream);
    if (ZSTD_isError(init_result)) {
        tools_loge("zstd_decompress: ZSTD_initDStream error: %s\n", ZSTD_getErrorName(init_result));
        ZSTD_freeDStream(dstream);
        free(buffer);
        return -4;
    }

    ZSTD_inBuffer in = { src, src_size, 0 };
    ZSTD_outBuffer outbuf = { buffer, buffer_size, 0 };

    size_t remaining = src_size;
    size_t total_out = 0;

    while (in.pos < in.size) {
        if (outbuf.pos >= outbuf.size - 65536) {
            /* Need to grow buffer */
            size_t new_size = outbuf.size * 2;
            if (new_size > 512 * 1024 * 1024) new_size = 512 * 1024 * 1024;
            if (new_size == outbuf.size) {
                tools_loge("zstd_decompress: buffer full\n");
                break;
            }
            char *new_buffer = realloc(buffer, new_size);
            if (!new_buffer) {
                tools_loge("zstd_decompress: realloc failed\n");
                break;
            }
            buffer = new_buffer;
            outbuf.dst = buffer;
            outbuf.size = new_size;
        }

        size_t const ret = ZSTD_decompressStream(dstream, &outbuf, &in);
        if (ZSTD_isError(ret)) {
            tools_loge("zstd_decompress: ZSTD_decompressStream error: %s\n", ZSTD_getErrorName(ret));
            ZSTD_freeDStream(dstream);
            free(buffer);
            return -4;
        }
        total_out = outbuf.pos;
        if (ret == 0) break;  // End of stream
    }

    ZSTD_freeDStream(dstream);

    tools_logi("zstd_decompress: decompressed size=0x%zx\n", total_out);
    *out_size = total_out;
    *out = buffer;
    return 0;
}

/* Decompress an .xz stream (magic fd 37 7a 58 5a 00) using the bundled
   XZ Embedded decoder (lib/xz).  Multi-call mode with a dynamically
   allocated dictionary, so kernel payloads compressed with a large
   dictionary still decode, while dict_max caps memory use. */
static int xz_decompress(const uint8_t *src, size_t src_size, char **out, size_t *out_size)
{
    if (src_size < 6 || memcmp(src, KP_MAGIC_XZ, 6)) return -1;

    xz_crc32_init();
    struct xz_dec *s = xz_dec_init(XZ_DYNALLOC, 64u << 20); /* cap dict at 64 MiB */
    if (!s) return -1;

    size_t capacity = src_size * 8;
    if (capacity < (64u << 20)) capacity = 64u << 20;
    if (capacity > (512u << 20)) capacity = 512u << 20;
    uint8_t *buffer = malloc(capacity);
    if (!buffer) {
        xz_dec_end(s);
        return -1;
    }

    struct xz_buf b = { src, 0, src_size, buffer, 0, capacity };
    enum xz_ret ret;
    for (;;) {
        ret = xz_dec_run(s, &b);
        if (ret == XZ_STREAM_END) break;
        /* XZ_UNSUPPORTED_CHECK (with XZ_DEC_ANY_CHECK) means the stream uses
           a check type we don't verify (e.g. CRC64/SHA-256). This is a warning,
           not a reset request: the decoder has already consumed the header and
           the next call continues the same stream. */
        if (ret == XZ_UNSUPPORTED_CHECK) continue;
        if (ret != XZ_OK) {
            tools_loge("xz_decompress: xz_dec_run failed: %d\n", (int)ret);
            goto error;
        }
        if (b.out_pos == capacity) {
            /* Output full: grow and keep going. */
            if (capacity > SIZE_MAX / 2) goto error;
            size_t new_cap = capacity * 2;
            if (new_cap > (512u << 20)) new_cap = 512u << 20;
            if (new_cap == capacity) {
                tools_loge("xz_decompress: output buffer full at 0x%zx\n", capacity);
                goto error;
            }
            uint8_t *grown = realloc(buffer, new_cap);
            if (!grown) goto error;
            buffer = grown;
            capacity = new_cap;
            b.out = buffer;
            b.out_size = capacity;
        } else if (b.in_pos == b.in_size) {
            /* No input left and no progress possible: truncated stream. */
            tools_loge("xz_decompress: truncated xz stream\n");
            goto error;
        }
    }

    tools_logi("xz_decompress: decompressed size=0x%zx\n", b.out_pos);
    {
        char *shrunk = realloc(buffer, b.out_pos ? b.out_pos : 1);
        *out = shrunk ? (char *)shrunk : (char *)buffer;
    }
    *out_size = b.out_pos;
    xz_dec_end(s);
    return 0;

error:
    free(buffer);
    xz_dec_end(s);
    return -1;
}

/* Decompress a legacy LZ4 stream (magic 02 21 4c 18): a sequence of
   blocks, each prefixed with its big-endian compressed size, the last
   marked with size 0.  This is the format the kernel's own extractor
   handles for CONFIG_KERNEL_LZ4. */
static int lz4_legacy_decompress(const uint8_t *src, size_t src_size, char **out, size_t *out_size)
{
    if (src_size < 8 || memcmp(src, KP_MAGIC_LZ4L, 4)) return -1;

    size_t capacity = src_size * 8;
    if (capacity < (1u << 20)) capacity = 1u << 20;
    if (capacity > (512u << 20)) capacity = 512u << 20;
    char *buffer = malloc(capacity);
    if (!buffer) return -1;

    size_t in_pos = 4;   /* skip magic */
    size_t out_pos = 0;
    for (;;) {
        if (in_pos + 4 > src_size) {
            tools_loge("lz4_legacy_decompress: truncated block header\n");
            goto error;
        }
        uint32_t be = ((uint32_t)src[in_pos] << 24) | ((uint32_t)src[in_pos + 1] << 16) |
                      ((uint32_t)src[in_pos + 2] << 8) | (uint32_t)src[in_pos + 3];
        in_pos += 4;
        if (be == 0) break; /* end mark */
        if (be > src_size - in_pos) {
            tools_loge("lz4_legacy_decompress: truncated block\n");
            goto error;
        }
        if (out_pos + (64u << 20) > capacity) {
            if (capacity > SIZE_MAX / 2) goto error;
            size_t new_cap = capacity * 2;
            if (new_cap > (512u << 20)) new_cap = 512u << 20;
            if (new_cap == capacity) goto error;
            char *grown = realloc(buffer, new_cap);
            if (!grown) goto error;
            buffer = grown;
            capacity = new_cap;
        }
        /* Worst-case expansion of an LZ4 block is ~1/255 overhead, so
           64 MiB of headroom per block is plenty; grow if needed. */
        if (capacity - out_pos < (size_t)be + (be >> 8) + 64) {
            size_t need = out_pos + be + (be >> 8) + 64;
            if (need > (512u << 20)) {
                tools_loge("lz4_legacy_decompress: output too large\n");
                goto error;
            }
            char *grown = realloc(buffer, need);
            if (!grown) goto error;
            buffer = grown;
            capacity = need;
        }
        int decoded = LZ4_decompress_safe((const char *)src + in_pos, buffer + out_pos,
                                          (int)be, (int)(capacity - out_pos));
        if (decoded < 0) {
            tools_loge("lz4_legacy_decompress: LZ4_decompress_safe failed: %d\n", decoded);
            goto error;
        }
        out_pos += (size_t)decoded;
        in_pos += be;
    }

    tools_logi("lz4_legacy_decompress: decompressed size=0x%zx\n", out_pos);
    {
        char *shrunk = realloc(buffer, out_pos ? out_pos : 1);
        *out = shrunk ? shrunk : buffer;
    }
    *out_size = out_pos;
    return 0;

error:
    free(buffer);
    return -1;
}

/* Decompress an LZ4 frame (magic 04 22 4d 18) using the bundled lz4frame
   decoder. */
static int lz4_frame_decompress(const uint8_t *src, size_t src_size, char **out, size_t *out_size)
{
    if (src_size < 7 || memcmp(src, KP_MAGIC_LZ4, 4)) return -1;

    LZ4F_decompressionContext_t dctx = NULL;
    size_t rc = LZ4F_createDecompressionContext(&dctx, LZ4F_VERSION);
    if (LZ4F_isError(rc)) return -1;

    size_t capacity = src_size * 8;
    if (capacity < (64u << 20)) capacity = 64u << 20;
    if (capacity > (512u << 20)) capacity = 512u << 20;
    char *buffer = malloc(capacity);
    if (!buffer) {
        LZ4F_freeDecompressionContext(dctx);
        return -1;
    }

    size_t in_pos = 0;
    size_t out_pos = 0;
    for (;;) {
        size_t in_chunk = src_size - in_pos;
        size_t out_room = capacity - out_pos;
        size_t ret = LZ4F_decompress(dctx, buffer + out_pos, &out_room,
                                     src + in_pos, &in_chunk, NULL);
        if (LZ4F_isError(ret)) {
            tools_loge("lz4_frame_decompress: %s\n", LZ4F_getErrorName(ret));
            goto error;
        }
        in_pos += in_chunk;
        out_pos += out_room;
        if (ret == 0) break; /* frame complete */
        if (out_pos == capacity) {
            if (capacity > SIZE_MAX / 2 || capacity >= (512u << 20)) {
                tools_loge("lz4_frame_decompress: output buffer full at 0x%zx\n", capacity);
                goto error;
            }
            size_t new_cap = capacity * 2;
            if (new_cap > (512u << 20)) new_cap = 512u << 20;
            char *grown = realloc(buffer, new_cap);
            if (!grown) goto error;
            buffer = grown;
            capacity = new_cap;
        }
        if (in_pos == src_size && ret != 0) {
            /* No more input but frame not finished: truncated. */
            tools_loge("lz4_frame_decompress: truncated lz4 frame\n");
            goto error;
        }
    }

    tools_logi("lz4_frame_decompress: decompressed size=0x%zx\n", out_pos);
    {
        char *shrunk = realloc(buffer, out_pos ? out_pos : 1);
        *out = shrunk ? shrunk : buffer;
    }
    *out_size = out_pos;
    LZ4F_freeDecompressionContext(dctx);
    return 0;

error:
    free(buffer);
    LZ4F_freeDecompressionContext(dctx);
    return -1;
}

/* Decompress a bzip2 stream (magic "BZh" + level digit) using the bundled
   libbz2 in streaming mode, growing the output like gzip_decompress. */
static int bzip2_decompress(const uint8_t *src, size_t src_size, char **out, size_t *out_size)
{
    if (src_size < 4 || memcmp(src, KP_MAGIC_BZIP2, 3) || src[3] < '1' || src[3] > '9')
        return -1;

    bz_stream stream;
    memset(&stream, 0, sizeof(stream));
    if (BZ2_bzDecompressInit(&stream, 0, 0) != BZ_OK) return -1;

    size_t capacity = src_size * 6;
    if (capacity < (1u << 20)) capacity = 1u << 20;
    char *buffer = malloc(capacity);
    if (!buffer) {
        BZ2_bzDecompressEnd(&stream);
        return -1;
    }

    stream.next_in = (char *)src;
    stream.avail_in = src_size > UINT_MAX ? UINT_MAX : (unsigned int)src_size;

    for (;;) {
        if (stream.total_out_lo32 == (unsigned int)capacity ||
            stream.total_out_hi32 != 0) {
            if (capacity > SIZE_MAX / 2) goto error;
            char *grown = realloc(buffer, capacity * 2);
            if (!grown) goto error;
            buffer = grown;
            capacity *= 2;
        }
        stream.next_out = buffer + stream.total_out_lo32;
        size_t room = capacity - stream.total_out_lo32;
        stream.avail_out = room > UINT_MAX ? UINT_MAX : (unsigned int)room;

        int rc = BZ2_bzDecompress(&stream);
        if (rc == BZ_STREAM_END) break;
        if (rc != BZ_OK) {
            tools_loge("bzip2_decompress: BZ2_bzDecompress failed: %d\n", rc);
            goto error;
        }
        if (stream.avail_out) {
            tools_loge("bzip2_decompress: truncated bzip2 stream\n");
            goto error;
        }
    }

    {
        size_t total = (size_t)stream.total_out_lo32 + ((size_t)stream.total_out_hi32 << 32);
        char *shrunk = realloc(buffer, total ? total : 1);
        *out = shrunk ? shrunk : buffer;
        *out_size = total;
    }
    BZ2_bzDecompressEnd(&stream);
    return 0;

error:
    free(buffer);
    BZ2_bzDecompressEnd(&stream);
    return -1;
}

/* Decompress a raw lzma_alone stream (magic 5d 00 00).  The bundled XZ
   Embedded decoder only speaks the .xz container, so wrap the payload in a
   minimal .xz stream header and decode with lib/xz; the LZMA1 filter in an
   .xz stream is byte-compatible with lzma_alone's payload when the
   properties byte matches (0x5d = lc=3, lp=0, pb=2). */
static int lzma_alone_decompress(const uint8_t *src, size_t src_size, char **out, size_t *out_size)
{
    if (src_size < 13 || memcmp(src, KP_MAGIC_LZMA, 3)) return -1;
    /* lzma_alone header: props(1) dict_size(4 LE) uncompressed_size(8 LE).
       The bundled XZ Embedded decoder only speaks the .xz container, so
       decode via the external `xz -d --format=lzma` through temp files. */
    const char *dir = getenv("TMPDIR");
    if (!dir || !*dir) dir = ".";
    char tmp_in[512], tmp_out[512];
    snprintf(tmp_in, sizeof(tmp_in), "%s/kptools-lzmain-XXXXXX", dir);
    snprintf(tmp_out, sizeof(tmp_out), "%s/kptools-lzmaout-XXXXXX", dir);

    int fd = mkstemp(tmp_in);
    if (fd < 0) return -1;
    FILE *fin = fdopen(fd, "wb");
    if (!fin) { close(fd); unlink(tmp_in); return -1; }
    if (fwrite(src, 1, src_size, fin) != src_size) { fclose(fin); unlink(tmp_in); return -1; }
    fclose(fin);

    int fd2 = mkstemp(tmp_out);
    if (fd2 < 0) { unlink(tmp_in); return -1; }
    close(fd2);

    char cmd[1200];
    snprintf(cmd, sizeof(cmd), "xz -d --format=lzma -c '%s' > '%s' 2>/dev/null", tmp_in, tmp_out);
    int rc = system(cmd);
    unlink(tmp_in);
    if (rc != 0) {
        tools_loge("lzma_alone_decompress: external xz --format=lzma failed (rc=%d)\n", rc);
        unlink(tmp_out);
        return -1;
    }
    int file_len = 0;
    char *buf = NULL;
    read_file(tmp_out, &buf, &file_len);
    unlink(tmp_out);
    if (!buf || file_len <= 0) {
        free(buf);
        return -1;
    }
    *out = buf;
    *out_size = (size_t)file_len;
    return 0;
}

/* Identify the codec of a payload by its leading magic bytes.
   Returns a short name, or NULL if unknown. */
static const char *payload_codec_name(const uint8_t *p, size_t avail)
{
    if (avail >= 3 && !memcmp(p, KP_MAGIC_GZIP, 3)) return "gzip";
    if (avail >= 4 && !memcmp(p, KP_MAGIC_ZSTD, 4)) return "zstd";
    if (avail >= 6 && !memcmp(p, KP_MAGIC_XZ, 6)) return "xz";
    if (avail >= 4 && !memcmp(p, KP_MAGIC_LZ4, 4)) return "lz4";
    if (avail >= 4 && !memcmp(p, KP_MAGIC_LZ4L, 4)) return "lz4-legacy";
    if (avail >= 3 && !memcmp(p, KP_MAGIC_LZMA, 3)) return "lzma";
    if (avail >= 3 && !memcmp(p, KP_MAGIC_BZIP2, 3)) return "bzip2";
    return NULL;
}

/* Decompress a payload of any supported codec, chosen by magic. */
static int payload_decompress(const uint8_t *src, size_t src_size, char **out, size_t *out_size)
{
    if (src_size >= 3 && !memcmp(src, KP_MAGIC_GZIP, 3))
        return gzip_decompress(src, src_size, out, out_size);
    if (src_size >= 4 && !memcmp(src, KP_MAGIC_ZSTD, 4))
        return zstd_decompress(src, src_size, out, out_size);
    if (src_size >= 6 && !memcmp(src, KP_MAGIC_XZ, 6))
        return xz_decompress(src, src_size, out, out_size);
    if (src_size >= 4 && !memcmp(src, KP_MAGIC_LZ4, 4))
        return lz4_frame_decompress(src, src_size, out, out_size);
    if (src_size >= 4 && !memcmp(src, KP_MAGIC_LZ4L, 4))
        return lz4_legacy_decompress(src, src_size, out, out_size);
    if (src_size >= 3 && !memcmp(src, KP_MAGIC_LZMA, 3))
        return lzma_alone_decompress(src, src_size, out, out_size);
    if (src_size >= 4 && !memcmp(src, KP_MAGIC_BZIP2, 3))
        return bzip2_decompress(src, src_size, out, out_size);
    return -1;
}

/* Scan [protected_start, protected_start + window) of the bzImage for the
   first offset whose bytes match a known compression magic.  Used as a
   fallback when the header's payload_offset does not point at a known
   magic (e.g. kernels whose boot protocol places the field elsewhere).
   Returns the absolute file offset, or 0 if nothing was found. */
static size_t scan_for_payload_magic(const uint8_t *bz, size_t bz_size,
                                     size_t protected_start, size_t window)
{
    size_t end = protected_start + window;
    if (end > bz_size) end = bz_size;
    for (size_t off = protected_start; off + 6 <= end; off++) {
        const char *codec = payload_codec_name(bz + off, end - off);
        if (codec) {
            tools_logi("payload magic scan: found %s magic at file offset 0x%zx\n", codec, off);
            return off;
        }
    }
    return 0;
}

/* /tmp does not exist on Android, where kptools normally runs. */
static void temp_template(char *buf, size_t buf_size, const char *tag)
{
    const char *dir = getenv("TMPDIR");
    if (!dir || !*dir) dir = getenv("TMP");
    if (!dir || !*dir) dir = getenv("TEMP");
    if (!dir || !*dir) dir = ".";
    snprintf(buf, buf_size, "%s/kptools-%s-XXXXXX", dir, tag);
}

/* Run an external gzip-format compressor (gzip, libdeflate-gzip, zopfli)
 * over the data through temporary files. Returns 0 and the compressed
 * buffer on success; the caller falls back to the next compressor on
 * failure. */
static int external_gzip_compress(const char *tool, const uint8_t *src, size_t src_size, char **out, size_t *out_size);

static int gzip_compress(const uint8_t *src, size_t src_size, char **out, size_t *out_size)
{
    return external_gzip_compress("gzip -9 -n -c", src, src_size, out, out_size);
}
static int external_gzip_compress(const char *tool, const uint8_t *src, size_t src_size, char **out, size_t *out_size)
{
    char tmp_in[512];
    char tmp_out[512];
    temp_template(tmp_in, sizeof(tmp_in), "extin");
    temp_template(tmp_out, sizeof(tmp_out), "extout");

    {
        int fd = mkstemp(tmp_in);
        if (fd < 0) return -1;
        FILE *fin = fdopen(fd, "wb");
        if (!fin) {
            close(fd);
            unlink(tmp_in);
            return -1;
        }
        if (fwrite(src, 1, src_size, fin) != src_size) {
            fclose(fin);
            unlink(tmp_in);
            return -1;
        }
        fclose(fin);
    }

    {
        int fd = mkstemp(tmp_out);
        if (fd < 0) {
            unlink(tmp_in);
            return -1;
        }
        close(fd);
    }

    char cmd[1200];
    snprintf(cmd, sizeof(cmd), "%s '%s' > '%s'", tool, tmp_in, tmp_out);
    int rc = system(cmd);
    unlink(tmp_in);
    if (rc != 0) {
        tools_loge("%s failed (rc=%d)\n", tool, rc);
        unlink(tmp_out);
        return -1;
    }

    int file_len = 0;
    char *buf = NULL;
    read_file(tmp_out, &buf, &file_len);
    unlink(tmp_out);
    if (!buf || file_len <= 0) {
        free(buf);
        return -1;
    }

    *out = buf;
    *out_size = (size_t)file_len;
    return 0;
}

/* In-process zstd fallback for Android and other hosts without the zstd CLI.
 * The output is an ordinary zstd frame accepted by the kernel decompressor. */
static int inprocess_zstd_compress(int level, const uint8_t *src, size_t src_size, char **out, size_t *out_size)
{
    size_t capacity = ZSTD_compressBound(src_size);
    char *buffer = (char *)malloc(capacity);
    if (!buffer) return -1;
    size_t result = ZSTD_compress(buffer, capacity, src, src_size, level);
    if (ZSTD_isError(result)) {
        tools_loge("in-process zstd compression failed: %s\n", ZSTD_getErrorName(result));
        free(buffer);
        return -1;
    }
    *out = buffer;
    *out_size = result;
    return 0;
}

/* In-process gzip, so a repack needs neither a temporary directory nor an
   external binary.  On the kernels tested this also packs a few KiB tighter
   than GNU gzip -9, which is often the difference between fitting the fixed
   payload slot and not. */
static int zlib_gzip_compress(const uint8_t *src, size_t src_size, char **out, size_t *out_size)
{
    z_stream stream = { 0 };
    if (deflateInit2(&stream, 9, Z_DEFLATED, 15 + 16, 8, Z_DEFAULT_STRATEGY) != Z_OK) return -1;

    size_t capacity = deflateBound(&stream, src_size);
    char *buffer = malloc(capacity);
    if (!buffer) {
        deflateEnd(&stream);
        return -1;
    }

    stream.next_in = (Bytef *)src;
    stream.next_out = (Bytef *)buffer;
    int rc = Z_OK;
    size_t consumed = 0;
    for (;;) {
        if (!stream.avail_in && consumed < src_size) {
            size_t chunk = src_size - consumed;
            stream.avail_in = chunk > UINT_MAX ? UINT_MAX : (uInt)chunk;
            consumed += stream.avail_in;
        }
        if (!stream.avail_out) {
            size_t room = capacity - stream.total_out;
            stream.avail_out = room > UINT_MAX ? UINT_MAX : (uInt)room;
            if (!stream.avail_out) break; /* deflateBound was wrong */
        }
        rc = deflate(&stream, consumed < src_size ? Z_NO_FLUSH : Z_FINISH);
        if (rc == Z_STREAM_END) break;
        if (rc != Z_OK) break;
    }
    if (rc != Z_STREAM_END) {
        tools_loge("zlib deflate failed: %d\n", rc);
        free(buffer);
        deflateEnd(&stream);
        return -1;
    }

    *out_size = stream.total_out;
    *out = buffer;
    deflateEnd(&stream);
    return 0;
}

static int gzip_pad_to_size(char **payload, size_t *payload_size, size_t target_size)
{
    if (*payload_size > target_size) return -1;
    size_t padding = target_size - *payload_size;
    if (!padding) return 0;

    char *padded = malloc(target_size);
    if (!padded) return -1;

    /* The WSA decompressor accepts bytes after a completed gzip stream but
       rejects optional gzip header fields. Keep the original header intact. */
    memcpy(padded, *payload, *payload_size);
    memset(padded + *payload_size, 0, padding);

    free(*payload);
    *payload = padded;
    *payload_size = target_size;
    return 0;
}

static int map_elf_load_segments(x86_bzimage_t *image)
{
    if (image->elf_size < sizeof(Elf64_Ehdr)) return -1;

    Elf64_Ehdr *ehdr = (Elf64_Ehdr *)image->elf;
    if (memcmp(ehdr->e_ident, ELFMAG, SELFMAG) || ehdr->e_ident[EI_CLASS] != ELFCLASS64 ||
        ehdr->e_ident[EI_DATA] != ELFDATA2LSB || ehdr->e_machine != EM_X86_64 || ehdr->e_phentsize != sizeof(Elf64_Phdr))
        return -1;
    if (ehdr->e_phoff > image->elf_size || (size_t)ehdr->e_phnum * sizeof(Elf64_Phdr) > image->elf_size - ehdr->e_phoff)
        return -1;

    Elf64_Phdr *phdr = (Elf64_Phdr *)(image->elf + ehdr->e_phoff);
    uint64_t phys_base = UINT64_MAX;
    uint64_t phys_end = 0;
    uint64_t virt_base = 0;

    for (int i = 0; i < ehdr->e_phnum; i++) {
        if (phdr[i].p_type != PT_LOAD || !phdr[i].p_filesz) continue;
        if (phdr[i].p_offset > image->elf_size || phdr[i].p_filesz > image->elf_size - phdr[i].p_offset) return -1;
        if (phdr[i].p_paddr < phys_base) {
            phys_base = phdr[i].p_paddr;
            virt_base = phdr[i].p_vaddr;
        }
        /* p_filesz may exceed p_memsz in a malformed image, and the copy loop
           below writes p_filesz bytes, so the span must cover both. */
        uint64_t span = phdr[i].p_memsz > phdr[i].p_filesz ? phdr[i].p_memsz : phdr[i].p_filesz;
        if (phdr[i].p_paddr + span > phys_end) phys_end = phdr[i].p_paddr + span;
    }
    if (phys_base == UINT64_MAX || phys_end <= phys_base || phys_end - phys_base > INT_MAX) return -1;

    image->flat_size = phys_end - phys_base;
    image->flat = calloc(1, image->flat_size);
    if (!image->flat) return -1;
    image->phys_base = phys_base;
    image->virt_base = virt_base;

    for (int i = 0; i < ehdr->e_phnum; i++) {
        if (phdr[i].p_type != PT_LOAD || !phdr[i].p_filesz) continue;
        uint64_t flat_offset = phdr[i].p_paddr - phys_base;
        if (flat_offset > image->flat_size || phdr[i].p_filesz > image->flat_size - flat_offset) return -1;
        memcpy(image->flat + flat_offset, image->elf + phdr[i].p_offset, phdr[i].p_filesz);
    }

    tools_logi("x86 bzImage payload: 0x%zx+0x%zx, ELF: 0x%zx, flat: 0x%zx, phys: 0x%llx, virt: 0x%llx\n",
               image->payload_start, image->payload_size, image->elf_size, image->flat_size,
               (unsigned long long)image->phys_base, (unsigned long long)image->virt_base);
    return 0;
}

int load_x86_bzimage(const char *path, x86_bzimage_t *image)
{
    memset(image, 0, sizeof(*image));

    int file_size = 0;
    read_file(path, &image->bzimage, &file_size);
    image->bzimage_size = file_size;
    tools_logi("file_size=0x%x\n", file_size);
    tools_logi("bzimage magic: %02x %02x %02x %02x at offset 0x1fe\n",
               image->bzimage[0x1fe], image->bzimage[0x1ff], image->bzimage[0x200], image->bzimage[0x201]);
    if (!is_x86_bzimage(image->bzimage, image->bzimage_size)) {
        tools_loge("not x86 bzimage\n");
        goto error;
    }

    uint8_t setup_sects = (uint8_t)image->bzimage[X86_SETUP_SECTS_OFFSET];
    if (!setup_sects) setup_sects = 4;
    size_t protected_start = ((size_t)setup_sects + 1) * 512;
    uint32_t payload_offset = get_le32(image->bzimage + X86_PAYLOAD_OFFSET_OFFSET);
    uint32_t payload_length = get_le32(image->bzimage + X86_PAYLOAD_LENGTH_OFFSET);
    image->payload_start = protected_start + payload_offset;
    image->payload_size = payload_length;
    /* Remember the stock geometry so the repack can keep the output inside it. */
    image->orig_payload_size = payload_length;
    image->orig_stream_size = payload_length;
    image->orig_init_size = get_le32(image->bzimage + X86_INIT_SIZE_OFFSET);
    image->orig_syssize = get_le32(image->bzimage + X86_SYSSIZE_OFFSET);
    tools_logi("setup_sects=%d, protected_start=0x%zx, payload_offset=0x%x, payload_length=0x%x\n",
               setup_sects, protected_start, payload_offset, payload_length);
    tools_logi("payload_start=0x%zx, payload_size=0x%zx\n", image->payload_start, image->payload_size);
    if (image->payload_start > image->bzimage_size || image->payload_size > image->bzimage_size - image->payload_start) {
        tools_loge("payload range error\n");
        goto error;
    }

    tools_logi("payload magic: %02x %02x %02x %02x\n",
               image->bzimage[image->payload_start],
               image->bzimage[image->payload_start + 1],
               image->bzimage[image->payload_start + 2],
               image->bzimage[image->payload_start + 3]);
    /* Robustness: the header's payload_offset is only meaningful relative to
       protected_start on boot protocol >= 2.10 images built the usual way;
       if the bytes at the computed payload_start are not a known compression
       magic, scan the first KP_PAYLOAD_SCAN_WINDOW bytes after
       protected_start for one and correct payload_start (payload_size then
       runs to the end of the file, as the real payload is the last thing in
       the image). */
    if (!payload_codec_name((const uint8_t *)image->bzimage + image->payload_start,
                            image->bzimage_size - image->payload_start)) {
        size_t found = scan_for_payload_magic((const uint8_t *)image->bzimage, image->bzimage_size,
                                              protected_start, KP_PAYLOAD_SCAN_WINDOW);
        if (found && found != image->payload_start) {
            tools_logi("payload_offset 0x%x looks wrong; corrected payload_start 0x%zx -> 0x%zx\n",
                       payload_offset, image->payload_start, found);
            image->payload_start = found;
            image->payload_size = image->bzimage_size - found;
        }
    }
    if (image->payload_start > image->bzimage_size || image->payload_size > image->bzimage_size - image->payload_start) {
        tools_loge("payload range error (after correction)\n");
        goto error;
    }

    const char *codec = payload_codec_name((const uint8_t *)image->bzimage + image->payload_start,
                                           image->bzimage_size - image->payload_start);
    tools_logi("payload codec: %s\n", codec ? codec : "unknown");
    /* Decompress with the codec selected by the payload magic: gzip, zstd,
       xz, lz4 (legacy or frame), lzma_alone or bzip2. */
    if (payload_decompress((uint8_t *)image->bzimage + image->payload_start, image->payload_size, &image->elf,
                           &image->elf_size) != 0) {
        tools_loge("payload decompression failed (all codecs)\n");
        goto error;
    }
    tools_logi("elf_size=0x%zx\n", image->elf_size);
    image->orig_elf_size = image->elf_size;
    if (image->elf_size > 0) {
        tools_logi("elf magic: %02x %02x %02x %02x\n",
                   image->elf[0], image->elf[1], image->elf[2], image->elf[3]);
    }
    if (map_elf_load_segments(image)) goto error;
    return 0;

error:
    free_x86_bzimage(image);
    return -1;
}

int sync_x86_flat_to_elf(x86_bzimage_t *image)
{
    Elf64_Ehdr *ehdr = (Elf64_Ehdr *)image->elf;
    Elf64_Phdr *phdr = (Elf64_Phdr *)(image->elf + ehdr->e_phoff);
    for (int i = 0; i < ehdr->e_phnum; i++) {
        if (phdr[i].p_type != PT_LOAD || !phdr[i].p_filesz) continue;
        if (phdr[i].p_paddr < image->phys_base || phdr[i].p_paddr - image->phys_base > image->flat_size ||
            phdr[i].p_filesz > image->flat_size - (phdr[i].p_paddr - image->phys_base))
            return -1;
        if (phdr[i].p_offset > image->elf_size || phdr[i].p_filesz > image->elf_size - phdr[i].p_offset) return -1;
        memcpy(image->elf + phdr[i].p_offset, image->flat + phdr[i].p_paddr - image->phys_base, phdr[i].p_filesz);
    }
    return 0;
}

/* Kernel virtual address of a flat-image offset.  The vaddr-paddr delta is
   per-segment, so it cannot be derived from virt_base alone. */
static int flat_offset_to_va(const x86_bzimage_t *image, uint64_t flat_offset, uint64_t *va)
{
    Elf64_Ehdr *ehdr = (Elf64_Ehdr *)image->elf;
    Elf64_Phdr *phdr = (Elf64_Phdr *)(image->elf + ehdr->e_phoff);
    for (int i = 0; i < ehdr->e_phnum; i++) {
        if (phdr[i].p_type != PT_LOAD || !phdr[i].p_memsz || phdr[i].p_paddr < image->phys_base) continue;
        uint64_t segment_offset = phdr[i].p_paddr - image->phys_base;
        if (flat_offset < segment_offset || flat_offset - segment_offset >= phdr[i].p_memsz) continue;
        *va = phdr[i].p_vaddr + (flat_offset - segment_offset);
        return 0;
    }
    return -1;
}

static const char *flat_offset_section_name(const x86_bzimage_t *image, uint64_t flat_offset)
{
    Elf64_Ehdr *ehdr = (Elf64_Ehdr *)image->elf;
    uint64_t va;

    if (flat_offset_to_va(image, flat_offset, &va) || !ehdr->e_shoff ||
        ehdr->e_shentsize != sizeof(Elf64_Shdr) || ehdr->e_shstrndx >= ehdr->e_shnum ||
        ehdr->e_shoff > image->elf_size ||
        (size_t)ehdr->e_shnum * sizeof(Elf64_Shdr) > image->elf_size - ehdr->e_shoff)
        return "<unknown>";

    Elf64_Shdr *shdr = (Elf64_Shdr *)(image->elf + ehdr->e_shoff);
    Elf64_Shdr *strtab = &shdr[ehdr->e_shstrndx];
    if (strtab->sh_offset > image->elf_size || strtab->sh_size > image->elf_size - strtab->sh_offset)
        return "<unknown>";
    const char *names = image->elf + strtab->sh_offset;

    for (int i = 0; i < ehdr->e_shnum; i++) {
        if (!(shdr[i].sh_flags & SHF_ALLOC) || !shdr[i].sh_size || va < shdr[i].sh_addr ||
            va - shdr[i].sh_addr >= shdr[i].sh_size || shdr[i].sh_name >= strtab->sh_size)
            continue;
        return names + shdr[i].sh_name;
    }
    return "<gap>";
}

static bool flat_range_ok(const x86_bzimage_t *image, uint64_t offset, uint64_t size)
{
    return offset <= image->flat_size && size <= image->flat_size - offset;
}

/* Decide whether [flat_offset, flat_offset+size) is a stretch of the image
   that nothing touches at boot, so the kpimg payload may be written there.
   True means safe to overwrite.

   Method: resolve the flat offset to a virtual address, then ask which section
   contains it.  The answer is either a section name, or "<gap>" when the range
   lands between two sections (the padding the linker emits for alignment).
   Those two answers are the only safe ones:

     ".bss"        NOBITS: the file bytes are irrelevant, the loader zeroes it.
     "<gap>"       no section owns it, so nothing in the kernel references it.

   Anything else — including the all-zero portions of `.init.scratch`,
   `.init.data`, or any PROGBITS section whose tail happens to be zeroes — is
   rejected: those bytes are live, and clobbering them hangs the guest.
   If the section table is missing or unreadable the function is conservative
   and returns false, which only costs us the hole. */
static bool is_flat_range_inert(const x86_bzimage_t *image, uint64_t flat_offset, uint64_t size)
{
    Elf64_Ehdr *ehdr = (Elf64_Ehdr *)image->elf;

    if (!ehdr->e_shoff || ehdr->e_shoff > image->elf_size ||
        ehdr->e_shentsize != sizeof(Elf64_Shdr) || ehdr->e_shnum > image->elf_size / sizeof(Elf64_Shdr))
        return false;

    const char *name = flat_offset_section_name(image, flat_offset);
    if (strcmp(name, "<gap>") == 0) return true;
    if (strcmp(name, ".bss") != 0) return false;

    /* .bss is NOBITS, so it has no file bytes; the only reason a range inside
       it appears as zero in the flat image is that the flat image was built by
       concatenating p_filesz bytes from each segment.  Confirm the whole range
       really is inside the same .bss, since a straddling range would put part
       of the payload into whatever follows it. */
    Elf64_Shdr *shdr = (Elf64_Shdr *)(image->elf + ehdr->e_shoff);
    Elf64_Shdr *strtab = &shdr[ehdr->e_shstrndx];
    if (ehdr->e_shstrndx >= ehdr->e_shnum || strtab->sh_offset > image->elf_size ||
        strtab->sh_size > image->elf_size - strtab->sh_offset)
        return false;
    const char *names = (const char *)image->elf + strtab->sh_offset;

    for (int i = 0; i < ehdr->e_shnum; i++) {
        if (!(shdr[i].sh_flags & SHF_ALLOC) || shdr[i].sh_type != SHT_NOBITS || !shdr[i].sh_size) continue;
        if (shdr[i].sh_name >= strtab->sh_size) continue;
        if (strcmp(names + shdr[i].sh_name, ".bss") != 0) continue;
        uint64_t va;
        if (flat_offset_to_va(image, flat_offset, &va)) return false;
        return va >= shdr[i].sh_addr && (uint64_t)size <= shdr[i].sh_size - (va - shdr[i].sh_addr);
    }
    return false;
}

/* Find an all-zero run of `need` bytes, 16-byte aligned, inside the flat
   image, that lies ENTIRELY within one PT_LOAD's p_filesz.  A region meeting
   that description is already mapped and already copied into memory by the
   boot decompressor's parse_elf(), so occupying it changes no ELF header and
   no segment size.  Preference order: the executable segment first (so the
   payload shares the text's KASLR slide and its RX mapping), then the lowest
   flat offset.  Returns 0 and writes the 16-aligned offset on success, or -1
   when no PT_LOAD carries a hole this large.

   The scan is O(flat_size) with a single pass; it stops at the first hole
   that fits, so a kernel whose padding is early in the image is found
   without walking the rest of it.

   A hole is only safe when nothing reads it.  All zero bytes alone do not
   prove that: several kernel sections are all-zero at rest yet live during
   early boot (`.init.scratch` is the bootstrap stack region, `.init.data`
   holds init data the init code dereferences). Placing the payload in one of
   those hangs the guest with zero serial output.  So each candidate must also
   pass is_flat_range_inert(): only `.bss` (zero-filled at load, and .BTF and
   pad stretches) qualify, plus the alignment hole between sections, which has
   no section at all. */
static int find_x86_zero_hole(const x86_bzimage_t *image, size_t need, uint64_t *out_offset)
{
    const Elf64_Ehdr *ehdr = (const Elf64_Ehdr *)image->elf;
    const Elf64_Phdr *phdr = (const Elf64_Phdr *)(image->elf + ehdr->e_phoff);

    int rc = -1;
    uint64_t best = 0;
    int best_exec = -1; /* 1 = executable segment, 0 = not; -1 = nothing yet */

    for (int i = 0; i < ehdr->e_phnum; i++) {
        if (phdr[i].p_type != PT_LOAD || !phdr[i].p_filesz) continue;
        uint64_t seg_flat = phdr[i].p_paddr - image->phys_base;
        /* Flat ranges only: the flat image is what p_paddr/p_filesz describe. */
        if (!flat_range_ok(image, seg_flat, phdr[i].p_filesz)) continue;

        int exec = (phdr[i].p_flags & PF_X) ? 1 : 0;
        /* Prefer an executable segment; among equals prefer the lowest offset. */
        if (rc == 0 && best_exec == 1 && !exec) continue;

        uint64_t seg_end = seg_flat + phdr[i].p_filesz;
        uint64_t run_start = 0;
        bool in_run = false;
        for (uint64_t off = seg_flat; off < seg_end; off++) {
            if (image->flat[off] == 0) {
                if (!in_run) { in_run = true; run_start = off; }
                continue;
            }
            if (!in_run) continue;
            uint64_t run_end = off;
            in_run = false;
            /* 16-align inside the run, and keep the whole need fit before run_end. */
            uint64_t start = (run_start + 15) & ~15ull;
            if (start + need <= run_end) {
                if (!is_flat_range_inert(image, start, need)) break;
                if (rc != 0 || (exec && !best_exec) || (exec == best_exec && start < best)) {
                    rc = 0;
                    best = start;
                    best_exec = exec;
                }
                break; /* this segment is done: we only need its first fitting hole */
            }
        }
        if (!in_run) continue;
        uint64_t run_end = seg_end;
        uint64_t start = (run_start + 15) & ~15ull;
        if (start + need <= run_end) {
            if (!is_flat_range_inert(image, start, need)) continue;
            if (rc != 0 || (exec && !best_exec) || (exec == best_exec && start < best)) {
                rc = 0;
                best = start;
                best_exec = exec;
            }
        }
    }

    if (rc) return -1;
    *out_offset = best;
    return 0;
}

/* x86 kpimg blobs carry the preset at the tail (after the entry code),
   not at offset 0 — locate it by scanning for the magic. */
static preset_t *find_kpimg_preset(void *kpimg, size_t kpimg_size)
{
    char magic[MAGIC_LEN] = KP_MAGIC;
    for (size_t off = 0; off + sizeof(preset_t) <= kpimg_size; off++) {
        if (!memcmp((char *)kpimg + off, magic, MAGIC_LEN))
            return (preset_t *)((char *)kpimg + off);
    }
    return NULL;
}

int inject_x86_kpimg(x86_bzimage_t *image, void *kpimg, size_t kpimg_size)
{
    if (kpimg_size < KP_X86_ENTRY_OFFSET + 8 || kpimg_size < sizeof(preset_t)) return -1;
    preset_t *preset = find_kpimg_preset(kpimg, kpimg_size);
    char magic[MAGIC_LEN] = KP_MAGIC;
    if (!preset ||
        memcmp(preset->header.magic, magic, MAGIC_LEN) ||
        !(preset->header.config_flags & CONFIG_FLAG_X86_64))
        return -1;

    /* The whole kpimg goes in, preset included: the runtime addresses its own
       setup_preset_t relative to the blob base, and unpatch locates the blob by
       scanning for the preset magic. The blob's .bss is stripped by objcopy,
       so callers pad the file with a full preset_t; verify that tail is there. */
    size_t preset_tail0 = kpimg_size - ((char *)preset - (char *)kpimg);
    if (preset_tail0 < sizeof(preset_t)) {
        tools_loge("kpimg preset truncated: 0x%zx bytes at tail, need 0x%zx\n", preset_tail0, sizeof(preset_t));
        return -1;
    }
    size_t runtime_size = kpimg_size;

    kallsym_t kallsym;
    if (analyze_kallsym_info(&kallsym, image->flat, image->flat_size, X86_64, 1)) {
        tools_loge("cannot resolve x86 start_kernel\n");
        return -1;
    }
    int32_t start_kernel_offset = get_symbol_offset(&kallsym, image->flat, "start_kernel");
    /* HDR_BACKUP_SIZE, not CALL_PATCH_SIZE: unpatch restores the full backup. */
    if (start_kernel_offset < 0 || !flat_range_ok(image, (uint64_t)start_kernel_offset, HDR_BACKUP_SIZE)) {
        tools_loge("x86 start_kernel is unavailable\n");
        return -1;
    }

    uint64_t hook_offset = 0;
    if (find_x86_hook_site(&kallsym, image->flat, image->flat_size, (uint64_t)start_kernel_offset, &hook_offset)) {
        tools_loge("unsupported x86 start_kernel prologue; expected a five-byte ftrace NOP, an endbr64 + NOP, or a "
                   "call __fentry__ slot\n");
        return -1;
    }
    uint8_t *call_site = (uint8_t *)image->flat + start_kernel_offset + hook_offset;

    Elf64_Ehdr *ehdr = (Elf64_Ehdr *)image->elf;
    Elf64_Phdr *phdr = (Elf64_Phdr *)(image->elf + ehdr->e_phoff);

    /* Placement strategy (boot-verified 2026-11-10, Ubuntu 7.0.0-42-generic):
     *
     * 1. Allocating the kpimg inside an all-zero run that an existing PT_LOAD
     *    ALREADY covers costs nothing: p_filesz/p_memsz stay as-is, the boot
     *    decompressor's parse_elf already copies those bytes into memory, and
     *    the compressed stream only grows by the payload's own entropy.  This
     *    is preferred, because the repack must fit the stock payload slot and
     *    the stock slot has essentially no headroom.
     *
     * 2. If no hole is large enough, fall back to extending the executable
     *    PT_LOAD into the alignment gap that follows it (before the next
     *    PT_LOAD). The gap is part of the segment's last 2MB page, so the
     *    kernel's early RX mapping covers it, parse_elf copies it into memory,
     *    and KASLR slides it together with the text -- the rel32 call site and
     *    the trampoline stay in range. Dense kernels ship no zero-run holes big
     *    enough for the runtime, so this segment extension is the fallback.
     *
     * Caveat on holes: a hole is only "free" if nothing else reaches into it.
     * _kpimg placement over the fentry exit stub_ is the documented failure:
     * __fentry__'s `jmp <tail>` lands inside the hole, so a trampoline that
     * calls __fentry__ executes payload bytes and hangs.  The 8-byte trampoline
     * avoids that entirely by not replaying the displaced call. */
    size_t need = (runtime_size + 15) & ~15ull;
    need += TRAMPOLINE_SIZE;
    uint64_t hole_flat_offset = 0;
    int have_hole = find_x86_zero_hole(image, need, &hole_flat_offset) == 0;

    Elf64_Phdr *payload_segment = NULL;
    Elf64_Phdr *next_segment = NULL;
    uint64_t payload_segment_index = 0;
    for (int i = 0; i < ehdr->e_phnum; i++) {
        if (phdr[i].p_type != PT_LOAD || !(phdr[i].p_flags & PF_X)) continue;
        payload_segment = &phdr[i];
        payload_segment_index = i;
        for (int j = 0; j < ehdr->e_phnum; j++) {
            if (phdr[j].p_type != PT_LOAD || j == i) continue;
            if (phdr[j].p_paddr > payload_segment->p_paddr &&
                (!next_segment || phdr[j].p_paddr < next_segment->p_paddr))
                next_segment = &phdr[j];
        }
        break;
    }
    if (!payload_segment) {
        tools_loge("x86 image has no executable PT_LOAD segment\n");
        return -1;
    }

    uint64_t segment_flat_base = payload_segment->p_paddr - image->phys_base;
    uint64_t orig_text_filesz = payload_segment->p_filesz;
    uint64_t text_end_flat = segment_flat_base + orig_text_filesz;
    uint64_t gap_end_flat = image->flat_size;
    uint64_t file_gap = image->elf_size - (payload_segment->p_offset + orig_text_filesz);
    if (next_segment) {
        uint64_t next_flat = next_segment->p_paddr - image->phys_base;
        if (next_flat > text_end_flat) gap_end_flat = next_flat;
        uint64_t next_file = next_segment->p_offset;
        if (next_file > payload_segment->p_offset + orig_text_filesz) {
            file_gap = next_file - (payload_segment->p_offset + orig_text_filesz);
        }
    }
    uint64_t payload_flat_offset;
    uint64_t trampoline_flat_offset;
    uint64_t extended_size = 0;
    if (have_hole) {
        /* Preferred path: the hole is already inside a PT_LOAD, so no header
         * field changes and no growth.  Align the blob up so the trampoline
         * never straddles the hole's end. */
        payload_flat_offset = hole_flat_offset;
        trampoline_flat_offset = (payload_flat_offset + runtime_size + 15) & ~15ull;
        extended_size = 0;
    } else {
        payload_flat_offset = (text_end_flat + 15) & ~15ull;
        trampoline_flat_offset = (payload_flat_offset + runtime_size + 15) & ~15ull;
        uint64_t extension_end = trampoline_flat_offset + TRAMPOLINE_SIZE;
        extended_size = extension_end - text_end_flat;
        if (extension_end > gap_end_flat || extended_size > file_gap) {
            tools_loge("x86 text/data gap has no room for kpimg: need 0x%zx, flat gap 0x%llx, file gap 0x%llx\n",
                       (size_t)extended_size, (unsigned long long)(gap_end_flat - text_end_flat),
                       (unsigned long long)file_gap);
            return -1;
        }

        /* Grow the segment over payload + trampoline BEFORE the VA lookups, so
         * flat_offset_to_va() covers the extension and the boot decompressor's
         * parse_elf carries the region into memory. */
        payload_segment->p_filesz += extended_size;
        payload_segment->p_memsz += extended_size;
    }

    if (!flat_range_ok(image, payload_flat_offset, runtime_size) ||
        !flat_range_ok(image, trampoline_flat_offset, TRAMPOLINE_SIZE)) {
        tools_loge("x86 extension lands outside the flat image\n");
        return -1;
    }

    uint64_t trampoline_phys = image->phys_base + trampoline_flat_offset;
    uint64_t payload_phys = image->phys_base + payload_flat_offset;

    uint64_t call_site_va = 0;
    uint64_t trampoline_va = 0;
    uint64_t payload_entry = 0;
    if (flat_offset_to_va(image, (uint64_t)start_kernel_offset + hook_offset, &call_site_va) ||
        flat_offset_to_va(image, trampoline_flat_offset, &trampoline_va) ||
        flat_offset_to_va(image, payload_flat_offset + KP_X86_ENTRY_OFFSET, &payload_entry)) {
        tools_loge("cannot map an x86 flat offset back to a kernel virtual address\n");
        return -1;
    }

    /* x86 use of the shared preset fields; remove_x86_kpimg() reads them back:
         setup_offset       flat offset of the injected blob (and of this preset)
         kpimg_size         injected blob size
         paging_init_offset flat offset of the 8-byte trampoline
         map_offset         flat offset of the patched start_kernel call site
         x86_orig_text_filesz / x86_extended_size: the segment extension, so
         unpatch can shrink the PT_LOAD back and zero the extension  */
    setup_preset_t *setup = &preset->setup;
    setup->kimg_size = (int64_t)orig_text_filesz;
    setup->kpimg_size = kpimg_size;
    setup->kernel_size = payload_segment->p_memsz;
    setup->page_shift = 12;
    setup->setup_offset = payload_flat_offset;
    setup->start_offset = start_kernel_offset;
    setup->extra_size = 0;
    setup->x86_orig_payload_size = image->payload_size;
    setup->map_offset = start_kernel_offset + hook_offset;
    setup->map_max_size = (int64_t)payload_segment_index;
    setup->paging_init_offset = trampoline_flat_offset;
    setup->x86_orig_text_filesz = (int64_t)orig_text_filesz;
    setup->x86_extended_size = (int64_t)extended_size;
    memcpy(setup->header_backup, call_site, HDR_BACKUP_SIZE);

    /* The exact bytes the hook displaces: the trampoline replays them before
       entering the payload.  header_backup holds HDR_BACKUP_SIZE bytes but
       only the first CALL_PATCH_SIZE are the displaced instruction(s). */

    /* Populate the architecture-neutral bootstrap symbols used by the first
       x86 runtime stage. They remain flat-image offsets, matching arm64's
       kernel-relative preset convention. Missing optional symbols are zero. */
    bool is_android = !!(preset->header.config_flags & CONFIG_ANDROID);
    if (fillin_patch_config(&kallsym, image->flat, (int)image->flat_size, &setup->patch_config, 0, is_android, false)) {
        return -1;
    }
    if (setup->patch_config.kallsyms_lookup_name) {
        setup->kallsyms_lookup_name_offset = (int64_t)setup->patch_config.kallsyms_lookup_name;
    }
    if (setup->patch_config.printk) {
        setup->printk_offset = (int64_t)setup->patch_config.printk;
    }
    /* The x86 runtime bootstraps every other symbol through
       kallsyms_lookup_name at boot; a kernel without it cannot be patched
       into anything useful, so refuse instead of shipping a dead patch. */
    if (!setup->kallsyms_lookup_name_offset) {
        tools_loge("x86 kernel has no usable kallsyms_lookup_name symbol\n");
        return -1;
    }

    uint8_t *trampoline = (uint8_t *)image->flat + trampoline_flat_offset;
    trampoline[0] = 0x50; /* push rax */
    /* call rel32 <payload entry>; position-independent, so KASLR-safe */
    if (put_rel32(trampoline + 1, 0xe8, trampoline_va + 1, payload_entry)) return -1;
    trampoline[6] = 0x58; /* pop rax */
    trampoline[7] = 0xc3; /* ret */
    if (put_rel32(call_site, 0xe8, call_site_va, trampoline_va)) return -1;

    /* Written last so that every setup_preset_t field above lands in the image. */
    memcpy(image->flat + payload_flat_offset, kpimg, runtime_size);

    tools_logi("x86 kpimg injected: text segment extended by 0x%llx, start_kernel 0x%llx (+%llu hook site), "
               "trampoline 0x%llx, payload flat 0x%llx+0x%zx, entry 0x%llx, kallsyms_lookup_name 0x%llx, "
               "printk 0x%llx\n",
               (unsigned long long)extended_size, (unsigned long long)call_site_va, (unsigned long long)hook_offset,
               (unsigned long long)trampoline_phys, (unsigned long long)payload_flat_offset, runtime_size,
               (unsigned long long)payload_entry, (unsigned long long)setup->kallsyms_lookup_name_offset,
               (unsigned long long)setup->printk_offset);
    return 0;
}

/* `kptools -l -i <bzImage>`: print patch information of an x86 bzImage in
   the same INI-like format the arm64 path emits, so the APatch manager
   (PatchesViewModel.parseBootimg) parses both identically. */
int print_x86_bzimage_patch_info(const char *path)
{
    x86_bzimage_t image;
    if (load_x86_bzimage(path, &image)) {
        tools_loge("load x86 bzImage failed: %s\n", path);
        return -1;
    }

    preset_t *found = NULL;
    char magic[MAGIC_LEN] = KP_MAGIC;
    for (size_t offset = 0; offset + sizeof(preset_t) <= image.flat_size; offset++) {
        if (memcmp(image.flat + offset, magic, MAGIC_LEN)) continue;
        preset_t *candidate = (preset_t *)(image.flat + offset);
        if (!(candidate->header.config_flags & CONFIG_FLAG_X86_64)) continue;
        /* setup_offset records the injected blob's flat base, while this
         * scan finds the preset near the blob tail. Validate the base by
         * range rather than requiring it to equal the preset offset. */
        if (candidate->setup.setup_offset < 0 ||
            (uint64_t)candidate->setup.setup_offset >= image.flat_size) continue;
        found = candidate;
        break;
    }

    fprintf(stdout, INFO_KERNEL_IMG_SESSION "\n");
    static const char banner_prefix[] = "Linux version ";
    const size_t prefix_len = sizeof(banner_prefix) - 1;
    const char *banner = NULL;
    for (size_t i = 0; i + prefix_len <= image.flat_size; i++) {
        if (!memcmp(image.flat + i, banner_prefix, prefix_len)) {
            banner = (const char *)image.flat + i;
            break;
        }
    }
    if (banner) {
        size_t room = image.flat_size - (size_t)(banner - (const char *)image.flat);
        size_t len = 0;
        while (len + 1 < room && len < 255 && banner[len] && banner[len] != '\n') len++;
        fwrite(banner, 1, len, stdout);
        fputc('\n', stdout);
    }
    fprintf(stdout, "patched=%s\n", found ? "true" : "false");

    if (found) {
        print_preset_info(found);
        fprintf(stdout, INFO_EXTRA_SESSION "\n");
        uint64_t count = 0;
        if (found->setup.kpimg_size > 0 && found->setup.extra_size > 0) {
            uint64_t pos = (uint64_t)found->setup.setup_offset + (uint64_t)found->setup.kpimg_size;
            uint64_t end = pos + (uint64_t)found->setup.extra_size;
            while (pos <= end && end <= image.flat_size && end - pos >= sizeof(patch_extra_item_t)) {
                patch_extra_item_t *item = (patch_extra_item_t *)(image.flat + pos);
                if (item->type == EXTRA_TYPE_NONE) break;
                if (memcmp(item->magic, EXTRA_HDR_MAGIC, sizeof(item->magic))) break;
                uint64_t item_size = sizeof(*item);
                if (item->args_size > end - pos - item_size) break;
                item_size += item->args_size;
                if (item->con_size > end - pos - item_size) break;
                item_size += item->con_size;
                pos += item_size;
                count++;
            }
        }
        fprintf(stdout, "num=%llu\n", (unsigned long long)count);
    }

    free_x86_bzimage(&image);
    return 0;
}

int remove_x86_kpimg(x86_bzimage_t *image)
{    char magic[MAGIC_LEN] = KP_MAGIC;
    preset_t *preset = NULL;
    size_t preset_offset = 0;
    for (size_t offset = 0; offset + sizeof(preset_t) <= image->flat_size; offset++) {
        if (memcmp(image->flat + offset, magic, MAGIC_LEN)) continue;
        preset_t *candidate = (preset_t *)(image->flat + offset);
        if (!(candidate->header.config_flags & CONFIG_FLAG_X86_64)) continue;
        if (candidate->setup.setup_offset < 0 ||
            (uint64_t)candidate->setup.setup_offset >= image->flat_size) continue;
        preset = candidate;
        preset_offset = offset;
        break;
    }
    if (!preset) {
        tools_loge("x86 kpimg preset not found\n");
        return -1;
    }

    uint64_t blob_size = (uint64_t)preset->setup.kpimg_size;
    uint64_t extra_size = (uint64_t)preset->setup.extra_size;
    uint64_t payload_flat_offset = (uint64_t)preset->setup.setup_offset;
    uint64_t trampoline_offset = (uint64_t)preset->setup.paging_init_offset;
    uint64_t entry_offset = (uint64_t)preset->setup.map_offset;
    int64_t payload_slot_size = preset->setup.x86_orig_payload_size;
    /* Compatibility with early x86 patches, which stored the slot in
     * extra_size when no extras were present. */
    if (payload_slot_size <= 0 && preset->setup.extra_size >= image->payload_size &&
        (uint64_t)preset->setup.extra_size <= image->bzimage_size - image->payload_start)
        payload_slot_size = preset->setup.extra_size;
    /* segment-extension restore values */
    int64_t orig_text_filesz = preset->setup.x86_orig_text_filesz;
    int64_t extended_size = preset->setup.x86_extended_size;
    int segment_index = (int)preset->setup.map_max_size;
    x86_new_load_meta_t new_load_meta = { 0 };
    int has_new_load = !memcmp(preset->setup.additional, X86_NEW_LOAD_META_MAGIC, sizeof(new_load_meta.magic));
    if (has_new_load) memcpy(&new_load_meta, preset->setup.additional, sizeof(new_load_meta));
    uint64_t preset_offset_saved = preset_offset;
    if (preset->setup.kpimg_size <= 0 || preset->setup.paging_init_offset < 0 || preset->setup.map_offset < 0 ||
        blob_size > image->flat_size || extra_size > image->flat_size - blob_size ||
        !flat_range_ok(image, payload_flat_offset, (uint32_t)(blob_size + extra_size)) ||
        !flat_range_ok(image, trampoline_offset, TRAMPOLINE_SIZE) ||
        !flat_range_ok(image, entry_offset, HDR_BACKUP_SIZE)) {
        tools_loge("x86 kpimg preset describes an out-of-range region\n");
        return -1;
    }

    /* Injection extends the executable PT_LOAD into the alignment gap behind
     * it; undoing it means restoring the call site, zeroing the whole
     * extension (padding + payload + trampoline), and shrinking the segment
     * header back. write_x86_bzimage() syncs flat into the ELF afterwards. */
    uint8_t header_backup[HDR_BACKUP_SIZE];
    memcpy(header_backup, preset->setup.header_backup, HDR_BACKUP_SIZE);
    preset = NULL; /* about to be erased */

    if (has_new_load) {
        Elf64_Ehdr *ehdr = (Elf64_Ehdr *)image->elf;
        Elf64_Phdr *phdr = (Elf64_Phdr *)(image->elf + ehdr->e_phoff);
        uint64_t index = new_load_meta.segment_index;
        if (index != new_load_meta.original_phnum || ehdr->e_phnum != new_load_meta.original_phnum + 1 ||
            index != (uint64_t)segment_index || index >= ehdr->e_phnum ||
            new_load_meta.original_flat_size != payload_flat_offset ||
            new_load_meta.original_flat_size > image->flat_size ||
            new_load_meta.original_elf_size >= image->elf_size ||
            new_load_meta.original_init_size > UINT32_MAX ||
            new_load_meta.file_size < blob_size + extra_size + TRAMPOLINE_SIZE ||
            ehdr->e_shentsize != sizeof(Elf64_Shdr)) {
            tools_loge("x86 new-load metadata is inconsistent\n");
            return -1;
        }
        uint64_t trailer = ehdr->e_shoff + (uint64_t)ehdr->e_shnum * sizeof(Elf64_Shdr);
        uint64_t insertion = image->elf_size - new_load_meta.original_elf_size;
        if (trailer > new_load_meta.original_elf_size || new_load_meta.file_offset < trailer ||
            insertion != new_load_meta.file_offset - trailer + new_load_meta.file_size) {
            tools_loge("x86 new-load insertion geometry is inconsistent\n");
            return -1;
        }
        Elf64_Phdr *added = &phdr[index];
        if (added->p_type != PT_LOAD || added->p_offset != new_load_meta.file_offset ||
            added->p_filesz != new_load_meta.file_size || added->p_paddr < image->phys_base ||
            added->p_paddr - image->phys_base != payload_flat_offset ||
            new_load_meta.file_offset > image->elf_size ||
            new_load_meta.file_size > image->elf_size - new_load_meta.file_offset) {
            tools_loge("x86 new-load program header does not match its metadata\n");
            return -1;
        }

        memset(image->flat + payload_flat_offset, 0, blob_size + extra_size);
        memset(image->flat + trampoline_offset, 0, TRAMPOLINE_SIZE);
        memmove(image->elf + trailer, image->elf + trailer + insertion,
                new_load_meta.original_elf_size - trailer);
        memset(added, 0, sizeof(*added));
        ehdr->e_phnum = (uint16_t)new_load_meta.original_phnum;
        image->flat_size = new_load_meta.original_flat_size;
        image->elf_size = new_load_meta.original_elf_size;
        image->orig_init_size = (uint32_t)new_load_meta.original_init_size;
        image->restore_init_size = true;
    } else if (extended_size > 0 && orig_text_filesz > 0) {
        Elf64_Ehdr *ehdr = (Elf64_Ehdr *)image->elf;
        if (segment_index >= 0 && segment_index < ehdr->e_phnum) {
            Elf64_Phdr *phdr = (Elf64_Phdr *)(image->elf + ehdr->e_phoff);
            uint64_t ext_start = (phdr[segment_index].p_paddr - image->phys_base) + (uint64_t)orig_text_filesz;
            uint64_t ext_end = ext_start + (uint64_t)extended_size;
            if (flat_range_ok(image, ext_start, (uint32_t)(ext_end - ext_start))) {
                memset(image->flat + ext_start, 0, ext_end - ext_start);
            }
            phdr[segment_index].p_filesz = (uint64_t)orig_text_filesz;
            phdr[segment_index].p_memsz = (uint64_t)orig_text_filesz;
            /* also zero the ELF file bytes behind the extension: the patch-time
             * sync copied the payload into the file gap between text and data,
             * and the shrunk segment no longer covers them, so restore them
             * explicitly (the original gap is alignment padding = zeros) */
            uint64_t file_ext_start = phdr[segment_index].p_offset + (uint64_t)orig_text_filesz;
            if (file_ext_start + (uint64_t)extended_size <= image->elf_size) {
                memset(image->elf + file_ext_start, 0, (uint64_t)extended_size);
            }
        }
    } else {
        /* Hole placement: erase from the blob start, including extras. The
         * preset itself lives near the blob tail and is not the base. */
        memset(image->flat + payload_flat_offset, 0, blob_size + extra_size);
        memset(image->flat + trampoline_offset, 0, TRAMPOLINE_SIZE);
    }
    memcpy(image->flat + entry_offset, header_backup, HDR_BACKUP_SIZE);

    if (payload_slot_size > 0 && image->payload_start + (uint64_t)payload_slot_size <= image->bzimage_size) {
        image->payload_size = payload_slot_size;
        image->orig_payload_size = payload_slot_size;
    }

    tools_logi("x86 kpimg removed: blob 0x%zx+0x%llx, trampoline 0x%llx, restored call site 0x%llx\n",
               preset_offset_saved, (unsigned long long)blob_size, (unsigned long long)trampoline_offset,
               (unsigned long long)(image->phys_base + entry_offset));
    return 0;
}

/* Compute setup_header.init_size for the CURRENT (possibly patched) image.

   init_size is the RAM the level-0 decompressor reserves for the extracted
   vmlinux.  The reservation is a CEILING, not a tight fit: the decompressor
   runs below the loaded image and its own stack/bss live in the slack, so a
   value that is merely ">= image + 2 MiB" is NOT sufficient in general.

   Measured on real distro bzImages (porting/reports/repack_header_fix.md):
     i386 builds       init_size - flat span ~= 0
     x86_64 builds     init_size - flat span ~= 0x4bd000..0x4cb000
   i.e. the stock vendor reserves roughly 4.8-5 MiB of headroom on 64-bit.
   Computing only flat + 2 MiB therefore SHRINKS the reservation below what
   the stock image used, and the guest dies before producing a single byte of
   serial output -- which is exactly the failure this bug caused on Ubuntu
   7.0.0-42-generic (computed 0x4200000 vs stock 0x44bd000, a 2.77 MiB
   under-reservation).

   The rule is: compute the value the formula gives, then NEVER return less
   than the stock init_size.  Keeping the vendor's number costs nothing (it is
   only a reservation) and is the difference between booting and hanging. */
static uint32_t compute_init_size(const x86_bzimage_t *image, uint32_t kernel_alignment,
                                  uint32_t stock_init_size)
{
    if (!kernel_alignment) kernel_alignment = 0x200000; /* sane default: 2 MiB */
    uint64_t need = (uint64_t)image->flat_size + X86_INIT_SIZE_SLACK;
    need = (need + kernel_alignment - 1) & ~(uint64_t)(kernel_alignment - 1);
    /* A trailer-inserted PT_LOAD grows output_len even when its runtime flat
       extent is smaller. The decompressor reservation must cover both. */
    uint64_t output_need = ((uint64_t)image->elf_size + kernel_alignment - 1) &
                           ~(uint64_t)(kernel_alignment - 1);
    if (output_need > need) need = output_need;
    if (need > UINT32_MAX) need = UINT32_MAX;
    /* Floor at the stock reservation: the vendor already proved this amount of
       headroom is enough for this kernel, so it is always safe and sometimes
       strictly necessary. */
    if (stock_init_size > need) need = stock_init_size;
    return (uint32_t)need;
}

/* Zero the .BTF section in place (the section header is left in place and its
   size unchanged; only the bytes are cleared).

   Why: the x86 repack must fit the ORIGINAL payload slot, because the bytes
   after the stock compressed stream are live protected-mode code that the boot
   path still uses and that the stock slot deliberately excludes. The stock
   slot has essentially no headroom, so a payload that adds entropy has to buy
   it somewhere. .BTF is the one stretch of the image that is:

     - inside a PT_LOAD, so the kernel still loads it (no size change);
     - never executed, only read by bpftool/BTF-aware tooling;
     - between 7 and 9 MB of high-entropy data on a typical 6.x/7.x build,
       i.e. the largest single compression win available.

   Measured on Ubuntu 7.0.0-42-generic (Linux 7.0.0-42.42~24.04.1): zeroing
   .BTF (0x6cd427 bytes at flat 0x2373000) reclaims ~0x1c0000 of compressed
   stream, which pays for the kpimg (~0xe294 compressed) many times over;
   the resulting image boots to a complete dmesg with the KP payload running.
   Losing .BTF costs bpftool visibility into kernel types, and nothing else at
   runtime.  The section is only zeroed once the compress-retry chain has
   failed, so an image that would have fit anyway keeps its .BTF. */
/* Zero the .BTF section in place.
   BOTH the ELF buffer and the flat image must be zeroed: the flat image is a
   separate copy made by map_elf_load_segments(), and every later
   sync_x86_flat_to_elf() copies flat back over the ELF.  Zeroing only the ELF
   is silently undone by that copy -- which is exactly what the first version
   of this function did, so the .BTF budget was never actually reclaimed and
   the repack kept overflowing the stock payload slot.  Zeroing only the flat
   image is equally useless, because what actually gets compressed is
   image->elf.  Returns the number of bytes reclaimed, or 0 when the image
   carries no .BTF. */
static size_t zero_x86_btf(x86_bzimage_t *image)
{
    const Elf64_Ehdr *ehdr = (const Elf64_Ehdr *)image->elf;
    if (!ehdr->e_shoff || ehdr->e_shentsize != sizeof(Elf64_Shdr) || !ehdr->e_shnum) return 0;
    if (ehdr->e_shoff > image->elf_size ||
        (size_t)ehdr->e_shnum * sizeof(Elf64_Shdr) > image->elf_size - ehdr->e_shoff)
        return 0;

    const Elf64_Shdr *shdr = (const Elf64_Shdr *)(image->elf + ehdr->e_shoff);
    const Elf64_Shdr *shstr = &shdr[ehdr->e_shstrndx];
    if (shstr->sh_type != SHT_STRTAB || shstr->sh_offset > image->elf_size ||
        shstr->sh_size > image->elf_size - shstr->sh_offset)
        return 0;
    const char *shstrtab = (const char *)image->elf + shstr->sh_offset;

    for (int i = 0; i < ehdr->e_shnum; i++) {
        if (shdr[i].sh_type != SHT_PROGBITS || !(shdr[i].sh_flags & SHF_ALLOC)) continue;
        if (shdr[i].sh_offset > image->elf_size || shdr[i].sh_size > image->elf_size - shdr[i].sh_offset)
            continue;
        /* Name must be in-bounds of shstrtab and exactly ".BTF". */
        if (shdr[i].sh_name >= shstr->sh_size) continue;
        const char *name = shstrtab + shdr[i].sh_name;
        size_t room = shstr->sh_size - shdr[i].sh_name;
        if (room < 5) continue;
        if (memcmp(name, ".BTF", 4) != 0 || name[4] != '\0') continue;

        uint64_t btf_flat = shdr[i].sh_addr - image->virt_base;
        /* The section may be outside every PT_LOAD (SHF_ALLOC sections normally
           are not).  If so there is no flat image counterpart to clear, and the
           ELF-side zero alone is what counts. */
        if (!flat_range_ok(image, btf_flat, shdr[i].sh_size)) {
            tools_logw(".BTF is outside the flat image (va 0x%llx size 0x%llx); zeroing the ELF only\n",
                       (unsigned long long)shdr[i].sh_addr, (unsigned long long)shdr[i].sh_size);
            memset(image->elf + shdr[i].sh_offset, 0, shdr[i].sh_size);
            return shdr[i].sh_size;
        }
        memset(image->elf + shdr[i].sh_offset, 0, shdr[i].sh_size);
        memset(image->flat + btf_flat, 0, shdr[i].sh_size);
        return shdr[i].sh_size;
    }
    return 0;
}

/* The compressed boot code carries linked input_len/output_len values in its
   protected-mode suffix. They are separate from the bzImage setup header and
   from gzip's own trailer. Update the unique pair when present; growing the
   decompressed ELF without this record would make extraction fail. */
static int update_x86_linked_io_lengths(x86_bzimage_t *image, char *output, size_t output_size)
{
    if (image->orig_payload_size > image->bzimage_size - image->payload_start) return -1;
    size_t suffix = image->payload_start + image->orig_payload_size;
    if (suffix > image->bzimage_size || image->bzimage_size - suffix < 8) {
        if (image->elf_size != image->orig_elf_size) return -1;
        return 0;
    }

    uint8_t pair[8];
    put_le32(pair, (uint32_t)image->orig_stream_size);
    put_le32(pair + 4, (uint32_t)image->orig_elf_size);
    size_t found = SIZE_MAX;
    size_t matches = 0;
    for (size_t off = suffix; off + sizeof(pair) <= image->bzimage_size; off++) {
        if (memcmp(image->bzimage + off, pair, sizeof(pair))) continue;
        found = off;
        matches++;
    }
    if (matches != 1) {
        if (image->elf_size != image->orig_elf_size) {
            tools_loge("cannot update linked output_len: found %zu input/output pairs in suffix\n", matches);
            return -1;
        }
        return 0;
    }
    if (found > output_size || output_size - found < sizeof(pair)) return -1;
    put_le32(output + found, (uint32_t)image->stream_size);
    put_le32(output + found + 4, (uint32_t)image->elf_size);
    tools_logi("updated linked boot lengths at 0x%zx: input_len 0x%zx -> 0x%zx, output_len 0x%zx -> 0x%zx\n",
               found, image->orig_stream_size, image->stream_size, image->orig_elf_size, image->elf_size);
    return 0;
}

int write_x86_bzimage(x86_bzimage_t *image, const char *path)
{
    if (sync_x86_flat_to_elf(image)) return -1;

    /* HCS-SAFE REPACK: the output FILE keeps the ORIGINAL image's total size
       (hosts such as WSL 3.x HCS reject a patched bzImage that is larger than
       the original at CreateVm), so the recompressed stream must fit inside
       the original payload slot possibly extended into the file-tail slack;
       a tighter stream is zero-padded back to the slot so the file size is
       unchanged.  The setup-header fields that DESCRIBE the payload are
       rewritten to the true values of the new image instead of being left at
       the stock numbers: payload_length = actual compressed stream length
       (trailing zero padding beyond it is never read by the decompressor,
       which bounds its input with payload_len and stops at the end of the
       gzip/zstd frame), init_size = reservation for the new decompressed
       image, syssize = paragraphs covering the protected-mode image.

       Compressor chain: GNU gzip -9 first (reproduces the vendor payload byte
       for byte when nothing changed), then in-process zlib, then the tighter
       external gzip-compatible compressors libdeflate and zopfli.  All emit
       standard gzip streams the kernel's inflate accepts (zlib output is
       boot-proven on WSL2); libdeflate -12 / zopfli typically pack ~450 KiB
       tighter than gzip -9 on a 43 MB kernel ELF, which is what makes the
       extended image fit the original slot. */
    size_t slot = image->orig_payload_size ? image->orig_payload_size : image->payload_size;
    /* Optional non-HCS diagnostic: allow the output file to grow.  The default
     * remains byte-for-byte slot preservation for WSL/HCS and release images. */
    const char *slot_slack = getenv("KPTOOLS_SLOT_SLACK");
    if (slot_slack && *slot_slack) slot += (size_t)strtoull(slot_slack, NULL, 0);
    bool no_pad = getenv("KPTOOLS_NO_PAD") != NULL;
    char *payload = 0;
    size_t payload_size = 0;
    const char *backend = "gzip -9";
    int btf_zeroed = 0;
    /* Remember whether the stock payload was zstd (not gzip): those images
     * (e.g. Ubuntu 7.3.0 zstd bzImage) must be repacked as zstd, because the
     * kernel's decompressor is chosen by the payload magic at boot. */
    int orig_is_zstd = image->bzimage_size > image->payload_start + 4 &&
                       (uint8_t)image->bzimage[image->payload_start] == 0x28 &&
                       (uint8_t)image->bzimage[image->payload_start + 1] == 0xb5 &&
                       (uint8_t)image->bzimage[image->payload_start + 2] == 0x2f &&
                       (uint8_t)image->bzimage[image->payload_start + 3] == 0xfd;
    /* HARD LIMIT: the new compressed stream must fit inside the ORIGINAL
     * payload slot [payload_start, payload_start + orig_payload_size).
     *
     * Everything in the bzImage after the stock compressed payload is NOT
     * padding -- it is live protected-mode x86-64 code that the boot path
     * still uses, and the repacked image must carry it over byte for byte.
     * Verified by boot test on the Ubuntu 7.0.0-42-generic zstd bzImage:
     * stock stream ends at file 0x100caa5 (zstd frame end 0x100ca9d plus the
     * 8-byte checksum), and the remaining 0x38ee3 bytes disassemble as real
     * code (push/pop/call bodies, misaligned "GenuineIntel").  A repack whose
     * stream overruns that boundary overwrites 0xc2bf bytes of it and the
     * kernel never reaches a printable state -- zero bytes of serial output.
     *
     * max_slot is therefore bounded by the ORIGINAL payload length, not by
     * EOF: growing the slot into the tail slack ("file size unchanged") is
     * what silently destroyed the tail.  HCS never sees a larger file here,
     * because the stream is capped and the tail is copied verbatim. */
    size_t max_slot = slot;
    (void)max_slot;
    /* When the stock payload is zstd, the repack MUST be zstd too: the level-0
     * decompressor is selected by the payload magic at boot, so a gzip stream
     * in a zstd image is never inflated.  Try zstd FIRST, strongest first, and
     * only fall back to the gzip chain when no zstd level fits the slot. */
retry_after_btf_zero:
    if (orig_is_zstd) {
        /* zstd levels above 19 require --ultra; without it the CLI silently
         * clamps to 19, which packs ~100 KiB looser and no longer fits the
         * original payload slot -- that gap is what made the repacked image
         * unbootable (QEMU boot with zeroed tail: no console output at all).
         * Strongest first; --ultra -22 reproduces the vendor stream size. */
        static const char *zstd_levels[] = { "--ultra -22", "-22", "--ultra -20", "-19", "-15", "-12", "-9", "-3" };
        for (size_t i = 0; i < sizeof(zstd_levels) / sizeof(zstd_levels[0]); i++) {
            char cmd[64];
            snprintf(cmd, sizeof(cmd), "zstd %s -q -c", zstd_levels[i]);
            char *z = 0;
            size_t zs = 0;
            if (!external_gzip_compress(cmd, (uint8_t *)image->elf, image->elf_size, &z, &zs) && zs <= slot) {
                free(payload);
                payload = z;
                payload_size = zs;
                backend = cmd;
                tools_logi("x86 payload compressed with %s: 0x%zx (slot 0x%zx)\n", backend, payload_size, slot);
                /* slot stays at orig_payload_size: the tail begins exactly
                 * where the stock payload ended, so it must be copied from
                 * there, never from just past the (shorter) new stream. */
                break;
            }
            free(z);
        }
        if (!payload || payload_size > slot) {
            char *z = 0;
            size_t zs = 0;
            if (!inprocess_zstd_compress(22, (uint8_t *)image->elf, image->elf_size, &z, &zs)) {
                if (zs <= slot) {
                    free(payload);
                    payload = z;
                    payload_size = zs;
                    backend = "zstd library (level 22)";
                    tools_logi("x86 payload compressed with %s: 0x%zx (slot 0x%zx)\n", backend, payload_size,
                               slot);
                } else {
                    free(z);
                }
            }
        }
    }
    if (!payload || payload_size > slot) {
        if (gzip_compress((uint8_t *)image->elf, image->elf_size, &payload, &payload_size)) {
            payload = 0;
            payload_size = 0;
        }
        tools_logi("x86 payload compressed with %s: 0x%zx (slot 0x%zx)\n", backend, payload_size, slot);
    }
    if (!payload || payload_size > slot) {
        free(payload);
        payload = 0;
        payload_size = 0;
        backend = "zlib";
        if (zlib_gzip_compress((uint8_t *)image->elf, image->elf_size, &payload, &payload_size)) {
            payload = 0;
            payload_size = 0;
        }
        tools_logi("x86 payload compressed with %s: 0x%zx (slot 0x%zx)\n", backend, payload_size, slot);
    }
    if (!payload || payload_size > slot) {
        char *better = 0;
        size_t better_size = 0;
        if (!external_gzip_compress("libdeflate-gzip -12 -c", (uint8_t *)image->elf, image->elf_size, &better,
                                    &better_size)) {
            free(payload);
            payload = better;
            payload_size = better_size;
            backend = "libdeflate";
            tools_logi("x86 payload compressed with %s: 0x%zx (slot 0x%zx)\n", backend, payload_size, slot);
        }
    }
    if (!payload || payload_size > slot) {
        char *better = 0;
        size_t better_size = 0;
        if (!external_gzip_compress("zopfli --gzip -c -i 15", (uint8_t *)image->elf, image->elf_size, &better,
                                    &better_size)) {
            free(payload);
            payload = better;
            payload_size = better_size;
            backend = "zopfli";
            tools_logi("x86 payload compressed with %s: 0x%zx (slot 0x%zx)\n", backend, payload_size, slot);
        }
    }
    if (payload && payload_size <= slot) goto repack_ready;

    /* Last resort: zero .BTF and run the whole chain again.  .BTF is 7-9 MB of
       never-executed high-entropy data inside a PT_LOAD, so clearing it buys an
       order of magnitude more stream budget than any compressor setting can.
       It is only reached when every level has already failed, so an image that
       fit without it keeps its .BTF intact.

       Measured on Ubuntu 7.0.0-42-generic: the stock ELF (70,994,968 B) packs
       to 16,807,896 B of zstd, which just exceeds the 16,843,865 B stock slot;
       with .BTF (7,120,551 B) zeroed the same ELF packs to 14,902,963 B,
       comfortably inside it.  Without this step the x86 repack of any modern
       kernel cannot fit its stock slot, and the patched image is unbootable. */
    if (btf_zeroed) {
        tools_loge("cannot compress the extended image into the original bzImage payload slot 0x%zx (best: %s "
                   "0x%zx) even with .BTF zeroed; install libdeflate-tools / zopfli or shrink the kpimg payload\n",
                   slot, backend, payload_size);
        free(payload);
        return -1;
    }
    tools_logw("no compression level fits the stock payload slot 0x%zx (best %s 0x%zx); zeroing .BTF to reclaim "
               "stream budget (bpftool type visibility is lost, runtime is unaffected)\n",
               slot, backend, payload_size);
    /* Drop every partial result so the second pass re-compresses from scratch;
       reusing a buffer here would compare the new image against a stale stream. */
    free(payload);
    payload = 0;
    payload_size = 0;
    backend = "zstd --ultra -22";
    btf_zeroed = 1;
    size_t reclaimed = zero_x86_btf(image);
    if (!reclaimed) {
        tools_loge("image has no .BTF section to zero; the x86 repack cannot fit the stock payload slot\n");
        return -1;
    }
    tools_logi("zeroed .BTF: 0x%zx bytes reclaimed\n", reclaimed);
    /* No sync here: zero_x86_btf already cleared both the ELF and the flat
       image, and a flat->ELF copy can only overwrite what we just cleared
       with bytes we just cleared... except that it copies the WHOLE segment,
       so it would restore .BTF from whatever is still in flat.  It is cleared
       in both places, so the copy is a no-op for .BTF. */
    goto retry_after_btf_zero;

repack_ready:
    if (strcmp(backend, "gzip -9") != 0 && !orig_is_zstd) {
        tools_logw("x86 payload was packed with %s rather than GNU gzip; still a standard gzip stream the kernel "
                   "inflate accepts (zlib output is boot-proven on WSL2)\n",
                   backend);
    }
    if (orig_is_zstd && strstr(backend, "zstd") == NULL) {
        tools_loge("stock payload is zstd but the repack fell back to gzip: the level-0 decompressor selects the "
                   "codec by payload magic and would never inflate this\n");
        free(payload);
        return -1;
    }
    /* Remember the TRUE stream length before padding: this is what
       payload_length must advertise.  The level-0 decompressor bounds its
       input with payload_len (arch/x86/boot/compressed/decompress.c) and the
       gzip/zstd frame self-terminates, so trailing zero padding past the
       stream end is never read when payload_length says the stream ends
       earlier -- advertising the padded slot size instead makes the
       decompressor feed 450 KiB of zeros past the frame end and die with
       "uncompression error" (porting/reports/qemu_console2.md section 4). */
    size_t stream_size = payload_size;
    image->stream_size = stream_size;

    /* Zero-pad the tighter stream back to the full ORIGINAL payload slot so
       the output FILE size stays equal to the input size (HCS-safe).  The
       padding is confined to the slot: it lands past the end of the compressed
       frame (which the decompressor never reads, see stream_size below) and
       BEFORE the protected-mode tail, which is copied verbatim next.  Padding
       must never reach into that tail -- it is live code (see max_slot). */
    if (!no_pad && orig_is_zstd) {
        char *padded = (char *)malloc(slot);
        if (!padded) {
            free(payload);
            return -1;
        }
        memcpy(padded, payload, payload_size);
        memset(padded + payload_size, 0, slot - payload_size);
        free(payload);
        payload = padded;
        payload_size = slot;
    } else if (!no_pad && gzip_pad_to_size(&payload, &payload_size, slot)) {
        free(payload);
        return -1;
    }

    /* The stock file is [setup header][compressed payload][protected-mode
       tail].  The output keeps ALL THREE regions at their stock boundaries:
       header rewritten, payload repacked + zero-padded to the original slot,
       tail copied verbatim from the stock image at its original offset. */
    if (stream_size > slot) {
        tools_loge("repressed stream 0x%zx overruns the stock payload slot 0x%zx and would "
                   "destroy the protected-mode tail at 0x%zx; shrink the kpimg and retry\n",
                   stream_size, slot, image->payload_start + slot);
        free(payload);
        return -1;
    }
    size_t original_suffix_start = image->payload_start + image->orig_payload_size;
    size_t suffix_size = image->bzimage_size - original_suffix_start;
    size_t suffix_start = image->payload_start + (no_pad ? stream_size : slot);
    size_t output_size = (suffix_start + suffix_size + 15) & ~15ull;
    if (stream_size > UINT32_MAX) {
        tools_loge("compressed stream 0x%zx does not fit payload_length\n", stream_size);
        free(payload);
        return -1;
    }
    uint32_t new_payload_len = (uint32_t)stream_size;
    /* init_size / syssize describe the NEW protected-mode image, not the old
       one: the decompressed ELF grew (kpimg payload + trampoline injected),
       so the reservation must grow with it or the decompressor places the
       image over memory it still needs for itself. */
    uint32_t kernel_alignment = get_le32(image->bzimage + X86_KERNEL_ALIGNMENT_OFFSET);
    uint32_t new_init_size = image->restore_init_size
                                 ? image->orig_init_size
                                 : compute_init_size(image, kernel_alignment, image->orig_init_size);
    /* syssize is INDEPENDENT of the payload length: it counts the 16-byte
       paragraphs of the PE/EFI-stub protected-mode image, and on a real
       bzImage its value times 16 lands exactly on the end of the PE .text +
       .data raw sizes (measured on Ubuntu 7.0.0-42-generic: syssize 0x104020
       => 0x1040200, the PE section boundary, while payload_length's end is
       deep inside .text).  Recomputing it from the file size produced
       0x104099 for a byte-identical-size output, i.e. a needless churn on a
       field the boot path uses for relocation bounds.  Keep the stock value
       verbatim: the repack changes neither .text nor .data raw sizes. */
    uint32_t new_syssize = image->orig_syssize;
    int64_t size_delta = (int64_t)output_size - (int64_t)image->bzimage_size;
    if (size_delta) new_syssize = (uint32_t)((int64_t)image->orig_syssize + (size_delta + 15) / 16);

    char *output = malloc(output_size);
    if (!output) {
        free(payload);
        return -1;
    }

    memcpy(output, image->bzimage, image->bzimage_size);
    memcpy(output + image->payload_start, payload, payload_size);
    memcpy(output + suffix_start, image->bzimage + original_suffix_start, suffix_size);
    if (output_size > suffix_start + suffix_size)
        memset(output + suffix_start + suffix_size, 0, output_size - suffix_start - suffix_size);
    /* Rewrite the header fields that describe the payload to the true values
       of the new stream/image (see the comment at stream_size above). */
    put_le32(output + X86_PAYLOAD_LENGTH_OFFSET, new_payload_len);
    put_le32(output + X86_INIT_SIZE_OFFSET, new_init_size);
    if (new_syssize != image->orig_syssize) put_le32(output + X86_SYSSIZE_OFFSET, new_syssize);

    /* The trailing word: modern kernel builds (>= ~6.5, e.g. WSL2 6.18) ship
       bzImages with a zero final word -- the boot tools stopped writing a
       CRC and nothing in the boot path verifies one.  The suffix copy above
       already carried the original final word over verbatim, which keeps
       unpatch byte-identical with the source image; do not overwrite it
       with a computed CRC. */

    if (update_x86_linked_io_lengths(image, output, output_size)) {
        free(output);
        free(payload);
        return -1;
    }
    write_file(path, output, output_size, false);
    tools_logi("x86 bzImage repacked (HCS-safe): stream 0x%zx padded to slot 0x%zx, backend %s, "
               "file size unchanged 0x%zx\n",
               stream_size, slot, backend, output_size);
    tools_logi("x86 header rewritten for new image: payload_length 0x%x (stock 0x%zx), "
               "init_size 0x%x (stock 0x%x, flat 0x%zx, kernel_alignment 0x%x), syssize 0x%x (stock 0x%x)\n",
               new_payload_len, image->orig_payload_size, new_init_size, image->orig_init_size,
               image->flat_size, kernel_alignment, new_syssize, image->orig_syssize);
    tools_logi("x86 bzImage repacked: compressed stream within slot 0x%zx (backend %s), image 0x%zx -> 0x%zx\n",
               slot, backend, image->bzimage_size, output_size);
    free(output);
    free(payload);
    return 0;
}

void free_x86_bzimage(x86_bzimage_t *image)
{
    free(image->suffix_payload);
    free(image->flat);
    free(image->elf);
    free(image->bzimage);
    memset(image, 0, sizeof(*image));
}

/* Plan a separate, last-copied PT_LOAD whose source is inserted immediately
   before the KASLR relocation trailer. The source MUST begin beyond every
   legacy destination: parse_elf copies legacy LOADs before the new one, so a
   source in ELF-header padding would be overwritten by the first LOAD. */
static int x86_plan_new_load(const x86_bzimage_t *image, size_t need, uint64_t *file_offset,
                             uint64_t *new_paddr, uint64_t *new_vaddr, uint64_t *new_flat_size,
                             uint64_t *new_elf_size, uint64_t *trailer_start)
{
    const uint64_t align = 0x200000;
    const Elf64_Ehdr *ehdr = (const Elf64_Ehdr *)image->elf;
    const Elf64_Phdr *phdr = (const Elf64_Phdr *)(image->elf + ehdr->e_phoff);
    if (!need || ehdr->e_phentsize != sizeof(Elf64_Phdr) || ehdr->e_phnum == UINT16_MAX ||
        ehdr->e_shentsize != sizeof(Elf64_Shdr) || !ehdr->e_shoff)
        return -1;
    if (ehdr->e_shoff > image->elf_size ||
        (size_t)ehdr->e_shnum * sizeof(Elf64_Shdr) > image->elf_size - ehdr->e_shoff)
        return -1;

    uint64_t trailer = ehdr->e_shoff + (uint64_t)ehdr->e_shnum * sizeof(Elf64_Shdr);
    uint64_t phdr_end = ehdr->e_phoff + (uint64_t)(ehdr->e_phnum + 1) * sizeof(Elf64_Phdr);
    if (trailer > image->elf_size || phdr_end > trailer) return -1;

    uint64_t greatest_mem_end = 0;
    const Elf64_Phdr *last = NULL;
    for (int i = 0; i < ehdr->e_phnum; i++) {
        if (phdr[i].p_type != PT_LOAD) continue;
        uint64_t span = phdr[i].p_memsz > phdr[i].p_filesz ? phdr[i].p_memsz : phdr[i].p_filesz;
        if (phdr[i].p_paddr > UINT64_MAX - span) return -1;
        uint64_t end = phdr[i].p_paddr + span;
        if (end > greatest_mem_end) {
            greatest_mem_end = end;
            last = &phdr[i];
        }
    }
    if (!last || greatest_mem_end < image->phys_base ||
        greatest_mem_end - image->phys_base != image->flat_size)
        return -1;

    uint64_t payload_flat = image->flat_size;
    uint64_t paddr = image->phys_base + payload_flat;
    if (paddr < last->p_paddr || payload_flat > UINT64_MAX - need) return -1;
    uint64_t flat_end = payload_flat + need;
    uint64_t mapped_end = (payload_flat + align - 1) & ~(align - 1);
    if (mapped_end == payload_flat || flat_end > mapped_end) return -1;

    uint64_t vaddr = last->p_vaddr + (paddr - last->p_paddr);
    if ((paddr & (align - 1)) != (vaddr & (align - 1))) return -1;

    uint64_t candidate = trailer + ((paddr - trailer) & (align - 1));
    if (candidate < trailer || candidate > UINT64_MAX - need) return -1;
    /* No legacy destination can reach the new source before its turn. */
    if (candidate < payload_flat) return -1;
    if ((candidate & (align - 1)) != (paddr & (align - 1))) return -1;

    uint64_t insertion = candidate - trailer + need;
    if (insertion > UINT32_MAX || image->elf_size > UINT32_MAX - insertion) return -1;
    uint64_t output_size = image->elf_size + insertion;
    if (flat_end > output_size) return -1;
    if (candidate + need > output_size) return -1;

    *file_offset = candidate;
    *new_paddr = paddr;
    *new_vaddr = vaddr;
    *new_flat_size = flat_end;
    *new_elf_size = output_size;
    *trailer_start = trailer;
    return 0;
}

/* Inject through a new last PT_LOAD when no in-place hole or inter-segment gap
   exists. This is deliberately separate from the older placement paths so a
   new proof obligation cannot weaken their behavior. */
static int inject_x86_kpimg_new_load(x86_bzimage_t *image, void *kpimg, size_t kpimg_size, preset_t *preset,
                                     kallsym_t *kallsym, int32_t start_kernel_offset, uint64_t hook_offset,
                                     extra_config_t *extra_configs, int extra_config_num, size_t extra_total)
{
    if (kpimg_size > SIZE_MAX - extra_total) return -1;
    size_t runtime_size = kpimg_size + extra_total;
    if (runtime_size > SIZE_MAX - 15 - TRAMPOLINE_SIZE) return -1;
    size_t aligned_runtime = (runtime_size + 15) & ~15ull;
    size_t need = aligned_runtime + TRAMPOLINE_SIZE;

    uint64_t file_offset = 0, paddr = 0, vaddr = 0, new_flat_size = 0, new_elf_size = 0, trailer_start = 0;
    if (x86_plan_new_load(image, need, &file_offset, &paddr, &vaddr, &new_flat_size, &new_elf_size,
                          &trailer_start)) {
        tools_loge("x86 no overlap-safe trailer insertion + same-PMD memory range for a new PT_LOAD\n");
        return -1;
    }

    size_t original_elf_size = image->elf_size;
    size_t insertion = new_elf_size - original_elf_size;
    char *grown_elf = (char *)realloc(image->elf, new_elf_size);
    if (!grown_elf) return -1;
    image->elf = grown_elf;
    memmove(image->elf + trailer_start + insertion, image->elf + trailer_start, original_elf_size - trailer_start);
    memset(image->elf + trailer_start, 0, insertion);
    image->elf_size = new_elf_size;

    Elf64_Ehdr *ehdr = (Elf64_Ehdr *)image->elf;
    Elf64_Phdr *phdr = (Elf64_Phdr *)(image->elf + ehdr->e_phoff);
    uint16_t original_phnum = ehdr->e_phnum;
    uint64_t original_flat_size = image->flat_size;
    uint64_t payload_flat_offset = original_flat_size;
    uint64_t trampoline_flat_offset = payload_flat_offset + aligned_runtime;

    Elf64_Phdr added = { 0 };
    added.p_type = PT_LOAD;
    added.p_flags = PF_R | PF_W | PF_X;
    added.p_offset = file_offset;
    added.p_vaddr = vaddr;
    added.p_paddr = paddr;
    added.p_filesz = need;
    added.p_memsz = need;
    added.p_align = 0x200000;
    phdr[original_phnum] = added;
    ehdr->e_phnum = original_phnum + 1;

    int rc = -1;
    uint64_t call_site_va = 0, trampoline_va = 0, payload_entry = 0;
    if (flat_offset_to_va(image, (uint64_t)start_kernel_offset + hook_offset, &call_site_va) ||
        flat_offset_to_va(image, trampoline_flat_offset, &trampoline_va) ||
        flat_offset_to_va(image, payload_flat_offset + KP_X86_ENTRY_OFFSET, &payload_entry)) {
        tools_loge("cannot map new-load x86 offsets back to kernel virtual addresses\n");
        goto out_restore_phdr;
    }

    setup_preset_t *setup = &preset->setup;
    setup->kimg_size = 0;
    setup->kpimg_size = kpimg_size;
    setup->kernel_size = need;
    setup->page_shift = 12;
    setup->setup_offset = payload_flat_offset;
    setup->start_offset = start_kernel_offset;
    setup->extra_size = extra_total;
    setup->x86_orig_payload_size = image->payload_size;
    setup->map_offset = start_kernel_offset + hook_offset;
    setup->map_max_size = original_phnum;
    setup->paging_init_offset = trampoline_flat_offset;
    setup->x86_orig_text_filesz = 0;
    setup->x86_extended_size = 0;
    setup->x86_orig_memsz = 0;
    memcpy(setup->header_backup, image->flat + start_kernel_offset + hook_offset, HDR_BACKUP_SIZE);

    /* Fill kallsyms before reallocating flat: its token pointers refer to the
       original allocation and are not needed after this point. */
    bool is_android = !!(preset->header.config_flags & CONFIG_ANDROID);
    if (fillin_patch_config(kallsym, image->flat, (int)image->flat_size, &setup->patch_config, 0, is_android, false))
        goto out_restore_phdr;
    if (setup->patch_config.kallsyms_lookup_name)
        setup->kallsyms_lookup_name_offset = (int64_t)setup->patch_config.kallsyms_lookup_name;
    if (setup->patch_config.printk) setup->printk_offset = (int64_t)setup->patch_config.printk;
    if (!setup->kallsyms_lookup_name_offset) {
        tools_loge("x86 kernel has no usable kallsyms_lookup_name symbol\n");
        goto out_restore_phdr;
    }

    x86_new_load_meta_t meta = { 0 };
    memcpy(meta.magic, X86_NEW_LOAD_META_MAGIC, sizeof(meta.magic));
    meta.original_phnum = original_phnum;
    meta.original_flat_size = original_flat_size;
    meta.original_elf_size = original_elf_size;
    meta.original_init_size = image->orig_init_size;
    meta.file_offset = file_offset;
    meta.file_size = need;
    meta.segment_index = original_phnum;
    _Static_assert(sizeof(meta) <= sizeof(setup->additional), "new-load metadata exceeds fixed capacity");
    memset(setup->additional, 0, sizeof(setup->additional));
    memcpy(setup->additional, &meta, sizeof(meta));

    char *grown = (char *)realloc(image->flat, new_flat_size);
    if (!grown) goto out_restore_phdr;
    image->flat = grown;
    memset(image->flat + original_flat_size, 0, new_flat_size - original_flat_size);
    image->flat_size = new_flat_size;

    if (!flat_range_ok(image, payload_flat_offset, runtime_size) ||
        !flat_range_ok(image, trampoline_flat_offset, TRAMPOLINE_SIZE))
        goto out_restore_phdr;

    uint8_t *call_site = (uint8_t *)image->flat + start_kernel_offset + hook_offset;
    uint8_t *trampoline = (uint8_t *)image->flat + trampoline_flat_offset;
    trampoline[0] = 0x50;
    if (put_rel32(trampoline + 1, 0xe8, trampoline_va + 1, payload_entry)) goto out_restore_phdr;
    trampoline[6] = 0x58;
    trampoline[7] = 0xc3;
    if (put_rel32(call_site, 0xe8, call_site_va, trampoline_va)) goto out_restore_phdr;

    memcpy(image->flat + payload_flat_offset, kpimg, kpimg_size);
    uint8_t *extra_dst = image->flat + payload_flat_offset + kpimg_size;
    for (int i = 0; i < extra_config_num; i++) {
        extra_config_t *config = extra_configs + i;
        patch_extra_item_t *item = config->item;
        if (!item) goto out_restore_phdr;
        memcpy(extra_dst, item, sizeof(*item));
        extra_dst += sizeof(*item);
        if (item->args_size > 0 && config->set_args) {
            memcpy(extra_dst, config->set_args, item->args_size);
            extra_dst += item->args_size;
        }
        if (item->con_size > 0 && config->data) {
            memcpy(extra_dst, config->data, item->con_size);
            extra_dst += item->con_size;
        }
    }
    patch_extra_item_t empty_item = { 0 };
    memcpy(extra_dst, &empty_item, sizeof(empty_item));

    tools_logi("x86 new PT_LOAD injected: index %u, file 0x%llx+0x%zx, payload flat 0x%llx+0x%zx, "
               "trampoline 0x%llx, start_kernel 0x%llx (+%llu hook site), output/flat sizes 0x%zx/0x%llx\n",
               original_phnum, (unsigned long long)file_offset, need,
               (unsigned long long)payload_flat_offset, runtime_size,
               (unsigned long long)(image->phys_base + trampoline_flat_offset),
               (unsigned long long)call_site_va, (unsigned long long)hook_offset,
               image->elf_size, (unsigned long long)new_flat_size);
    rc = 0;

out_restore_phdr:
    if (rc) {
        ehdr = (Elf64_Ehdr *)image->elf;
        phdr = (Elf64_Phdr *)(image->elf + ehdr->e_phoff);
        memset(&phdr[original_phnum], 0, sizeof(phdr[original_phnum]));
        ehdr->e_phnum = original_phnum;
    }
    return rc;
}

/* Extended version of inject_x86_kpimg that supports embedding extra items
   (KPMs, shell scripts, etc.) after the main kpimg payload. The extra data
   is appended after the runtime blob, and the preset's extra_size field is
   updated to include it. */
int inject_x86_kpimg_with_extra(x86_bzimage_t *image, void *kpimg, size_t kpimg_size,
                                extra_config_t *extra_configs, int extra_config_num)
{
    if (kpimg_size < KP_X86_ENTRY_OFFSET + 8 || kpimg_size < sizeof(preset_t)) return -1;
    preset_t *preset = find_kpimg_preset(kpimg, kpimg_size);
    char magic[MAGIC_LEN] = KP_MAGIC;
    if (!preset ||
        memcmp(preset->header.magic, magic, MAGIC_LEN) ||
        !(preset->header.config_flags & CONFIG_FLAG_X86_64))
        return -1;

    /* Calculate total runtime size: kpimg + all extra items */
    size_t extra_total = 0;
    for (int i = 0; i < extra_config_num; i++) {
        extra_config_t *config = extra_configs + i;
        patch_extra_item_t *item = config->item;
        tools_logi("x86 extra[%d]: type=%d con_size=%d args_size=%d data=%p\n", i, item->type, item->con_size,
                   item->args_size, config->data);
        extra_total += sizeof(*item);
        if (item->args_size > 0) extra_total += item->args_size;
        extra_total += item->con_size;
    }
    /* Add terminating empty extra item */
    extra_total += sizeof(patch_extra_item_t);

    size_t runtime_size = kpimg_size + extra_total;

    kallsym_t kallsym;
    if (analyze_kallsym_info(&kallsym, image->flat, image->flat_size, X86_64, 1)) {
        tools_loge("cannot resolve x86 start_kernel\n");
        return -1;
    }
    int32_t start_kernel_offset = get_symbol_offset(&kallsym, image->flat, "start_kernel");
    /* HDR_BACKUP_SIZE, not CALL_PATCH_SIZE: unpatch restores the full backup. */
    if (start_kernel_offset < 0 || !flat_range_ok(image, (uint64_t)start_kernel_offset, HDR_BACKUP_SIZE)) {
        tools_loge("x86 start_kernel is unavailable\n");
        return -1;
    }

    uint64_t hook_offset = 0;
    if (find_x86_hook_site(&kallsym, image->flat, image->flat_size, (uint64_t)start_kernel_offset, &hook_offset)) {
        tools_loge("unsupported x86 start_kernel prologue; expected a five-byte ftrace NOP, an endbr64 + NOP, or a "
                   "call __fentry__ slot\n");
        return -1;
    }
    uint8_t *call_site = (uint8_t *)image->flat + start_kernel_offset + hook_offset;

    Elf64_Ehdr *ehdr = (Elf64_Ehdr *)image->elf;
    Elf64_Phdr *phdr = (Elf64_Phdr *)(image->elf + ehdr->e_phoff);

    /* Prefer the last executable PT_LOAD: when it is also the final LOAD, we
     * can append after it instead of requiring an existing text/data gap. */
    Elf64_Phdr *payload_segment = NULL;
    Elf64_Phdr *next_segment = NULL;
    uint64_t payload_segment_index = 0;
    for (int i = 0; i < ehdr->e_phnum; i++) {
        if (phdr[i].p_type != PT_LOAD || !(phdr[i].p_flags & PF_X)) continue;
        if (!payload_segment || phdr[i].p_paddr > payload_segment->p_paddr) {
            payload_segment = &phdr[i];
            payload_segment_index = i;
        }
    }
    if (payload_segment) {
        for (int i = 0; i < ehdr->e_phnum; i++) {
            if (phdr[i].p_type != PT_LOAD || phdr[i].p_paddr <= payload_segment->p_paddr) continue;
            if (!next_segment || phdr[i].p_paddr < next_segment->p_paddr) next_segment = &phdr[i];
        }
    }
    if (!payload_segment) {
        tools_loge("x86 image has no executable PT_LOAD segment\n");
        return -1;
    }

    uint64_t segment_flat_base = payload_segment->p_paddr - image->phys_base;
    uint64_t orig_text_filesz = payload_segment->p_filesz;
    uint64_t text_end_flat = segment_flat_base + orig_text_filesz;
    uint64_t gap_end_flat = image->flat_size;
    uint64_t file_gap = image->elf_size - (payload_segment->p_offset + orig_text_filesz);
    if (next_segment) {
        uint64_t next_flat = next_segment->p_paddr - image->phys_base;
        if (next_flat > text_end_flat) gap_end_flat = next_flat;
        uint64_t next_file = next_segment->p_offset;
        if (next_file > payload_segment->p_offset + orig_text_filesz) {
            file_gap = next_file - (payload_segment->p_offset + orig_text_filesz);
        }
    }
    /* The kpimg binary blob ends at the .setup.header (objcopy strips .bss),
       so its in-file setup_preset_t is not present. patch_update_x86() pads
       the blob with a full preset_t before calling us; the padded tail is
       what the runtime will use at boot, so it must be injected too.
       Keep the blob's own entry offset within the code region and account
       for the padded tail in the placement math. */
    size_t preset_tail = kpimg_size - ((char *)preset - (char *)kpimg);
    if (preset_tail < sizeof(preset_t)) {
        tools_loge("kpimg preset truncated: 0x%zx bytes at tail, need 0x%zx\n", preset_tail, sizeof(preset_t));
        return -1;
    }
    /* Prefer a zero hole inside an existing PT_LOAD: no phdr growth, so the
       repacked stream stays within the stock payload slot.  See the identical
       block in inject_x86_kpimg() for the rationale. */
    size_t xneed = (runtime_size + 15) & ~15ull;
    xneed += TRAMPOLINE_SIZE;
    uint64_t xhole_flat_offset = 0;
    int xhave_hole = find_x86_zero_hole(image, xneed, &xhole_flat_offset) == 0;

    uint64_t payload_flat_offset;
    uint64_t trampoline_flat_offset;
    uint64_t extended_size = 0;
    if (xhave_hole) {
        payload_flat_offset = xhole_flat_offset;
        trampoline_flat_offset = (payload_flat_offset + runtime_size + 15) & ~15ull;
        extended_size = 0;
    } else if (!next_segment) {
        return inject_x86_kpimg_new_load(image, kpimg, kpimg_size, preset, &kallsym, start_kernel_offset, hook_offset,
                                         extra_configs, extra_config_num, extra_total);
    } else {
        payload_flat_offset = (text_end_flat + 15) & ~15ull;
        trampoline_flat_offset = (payload_flat_offset + runtime_size + 15) & ~15ull;
        uint64_t extension_end = trampoline_flat_offset + TRAMPOLINE_SIZE;
        extended_size = extension_end - text_end_flat;
        if (extension_end > gap_end_flat || extended_size > file_gap) {
            tools_loge("x86 text/data gap has no room for kpimg+extra: need 0x%zx, flat gap 0x%llx, file gap 0x%llx\n",
                       (size_t)extended_size, (unsigned long long)(gap_end_flat - text_end_flat),
                       (unsigned long long)file_gap);
            return -1;
        }
        /* Grow the segment over payload + trampoline BEFORE the VA lookups */
        payload_segment->p_filesz += extended_size;
        payload_segment->p_memsz += extended_size;
    }
    /* Appending can move both allocations; refresh every derived pointer. */
    payload_segment = (Elf64_Phdr *)(image->elf + ((Elf64_Ehdr *)image->elf)->e_phoff) + payload_segment_index;
    call_site = (uint8_t *)image->flat + start_kernel_offset + hook_offset;

    if (!flat_range_ok(image, payload_flat_offset, runtime_size) ||
        !flat_range_ok(image, trampoline_flat_offset, TRAMPOLINE_SIZE)) {
        tools_loge("x86 extension lands outside the flat image\n");
        return -1;
    }

    uint64_t trampoline_phys = image->phys_base + trampoline_flat_offset;
    uint64_t payload_phys = image->phys_base + payload_flat_offset;

    uint64_t call_site_va = 0;
    uint64_t trampoline_va = 0;
    uint64_t payload_entry = 0;
    if (flat_offset_to_va(image, (uint64_t)start_kernel_offset + hook_offset, &call_site_va) ||
        flat_offset_to_va(image, trampoline_flat_offset, &trampoline_va) ||
        flat_offset_to_va(image, payload_flat_offset + KP_X86_ENTRY_OFFSET, &payload_entry)) {
        tools_loge("cannot map an x86 flat offset back to a kernel virtual address\n");
        return -1;
    }

    /* x86 use of the shared preset fields; remove_x86_kpimg() reads them back:
         setup_offset       flat offset of the injected blob (and of this preset)
         kpimg_size         injected blob size (kpimg only, not extra)
         kernel_size        segment memsz after extension
         page_shift         12
         setup_offset       flat offset of the injected blob (and of this preset)
         start_offset       start_kernel flat offset
         extra_size         total extra size (including KPMs, etc.)
         map_offset         flat offset of the patched start_kernel call site
         map_max_size       payload segment index
         paging_init_offset flat offset of the 8-byte trampoline
         x86_orig_text_filesz / x86_extended_size: the segment extension, so
         unpatch can shrink the PT_LOAD back and zero the extension  */
    setup_preset_t *setup = &preset->setup;
    setup->kimg_size = (int64_t)orig_text_filesz;
    setup->kpimg_size = kpimg_size; /* whole padded blob, preset tail included */
    setup->kernel_size = payload_segment->p_memsz;
    setup->page_shift = 12;
    setup->setup_offset = payload_flat_offset;
    setup->start_offset = start_kernel_offset;
    setup->extra_size = extra_total;
    setup->x86_orig_payload_size = image->payload_size;
    setup->map_offset = start_kernel_offset + hook_offset;
    setup->map_max_size = (int64_t)payload_segment_index;
    setup->paging_init_offset = trampoline_flat_offset;
    setup->x86_orig_text_filesz = (int64_t)orig_text_filesz;
    setup->x86_extended_size = (int64_t)extended_size;
    setup->x86_orig_memsz = 0;
    memcpy(setup->header_backup, call_site, HDR_BACKUP_SIZE);

    /* The exact bytes the hook displaces: the trampoline replays them before
       entering the payload.  header_backup holds HDR_BACKUP_SIZE bytes but
       only the first CALL_PATCH_SIZE are the displaced instruction(s). */

    /* Populate the architecture-neutral bootstrap symbols used by the first
       x86 runtime stage. They remain flat-image offsets, matching arm64's
       kernel-relative preset convention. Missing optional symbols are zero. */
    bool is_android = !!(preset->header.config_flags & CONFIG_ANDROID);
    if (fillin_patch_config(&kallsym, image->flat, (int)image->flat_size, &setup->patch_config, 0, is_android, false)) {
        return -1;
    }
    if (setup->patch_config.kallsyms_lookup_name) {
        setup->kallsyms_lookup_name_offset = (int64_t)setup->patch_config.kallsyms_lookup_name;
    }
    if (setup->patch_config.printk) {
        setup->printk_offset = (int64_t)setup->patch_config.printk;
    }
    /* The x86 runtime bootstraps every other symbol through
       kallsyms_lookup_name at boot; a kernel without it cannot be patched
       into anything useful, so refuse instead of shipping a dead patch. */
    if (!setup->kallsyms_lookup_name_offset) {
        tools_loge("x86 kernel has no usable kallsyms_lookup_name symbol\n");
        return -1;
    }

    uint8_t *trampoline = (uint8_t *)image->flat + trampoline_flat_offset;
    trampoline[0] = 0x50; /* push rax */
    /* call rel32 <payload entry>; position-independent, so KASLR-safe */
    if (put_rel32(trampoline + 1, 0xe8, trampoline_va + 1, payload_entry)) return -1;
    trampoline[6] = 0x58; /* pop rax */
    trampoline[7] = 0xc3; /* ret */
    if (put_rel32(call_site, 0xe8, call_site_va, trampoline_va)) return -1;

    /* Write the kpimg payload at payload_flat_offset */
    memcpy(image->flat + payload_flat_offset, kpimg, kpimg_size);

    /* Append extra items after the kpimg */
    uint64_t extra_flat_offset = payload_flat_offset + kpimg_size;
    uint8_t *extra_dst = image->flat + extra_flat_offset;
    for (int i = 0; i < extra_config_num; i++) {
        extra_config_t *config = extra_configs + i;
        patch_extra_item_t *item = config->item;

        /* Write extra item header */
        memcpy(extra_dst, item, sizeof(*item));
        extra_dst += sizeof(*item);

        /* Write args if present */
        if (item->args_size > 0 && config->set_args) {
            memcpy(extra_dst, config->set_args, item->args_size);
            extra_dst += item->args_size;
        }

        /* Write content */
        if (item->con_size > 0 && config->data) {
            memcpy(extra_dst, config->data, item->con_size);
            extra_dst += item->con_size;
        }
    }

    /* Write terminating empty extra item */
    patch_extra_item_t empty_item = { 0 };
    memcpy(extra_dst, &empty_item, sizeof(empty_item));

    /* Written last so that every setup_preset_t field above lands in the
       image. Only kpimg_size bytes: the kpimg buffer is exactly kpimg_size
       large, and the extra items written after it above must not be
       clobbered (copying runtime_size would read past the buffer and
       overwrite the extras with kpimg tail bytes). */
    memcpy(image->flat + payload_flat_offset, kpimg, kpimg_size);

    tools_logi("x86 kpimg injected: text segment extended by 0x%llx, start_kernel 0x%llx (+%llu hook site), "
               "trampoline 0x%llx, payload flat 0x%llx+0x%zx (kpimg 0x%zx + extra 0x%zx), entry 0x%llx, kallsyms_lookup_name 0x%llx, "
               "printk 0x%llx\n",
               (unsigned long long)extended_size, (unsigned long long)call_site_va, (unsigned long long)hook_offset,
               (unsigned long long)trampoline_phys, (unsigned long long)payload_flat_offset, runtime_size, kpimg_size, extra_total,
               (unsigned long long)payload_entry, (unsigned long long)setup->kallsyms_lookup_name_offset,
               (unsigned long long)setup->printk_offset);
    return 0;
}
