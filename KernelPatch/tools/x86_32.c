/* SPDX-License-Identifier: GPL-2.0-or-later */

#define _GNU_SOURCE
#include "x86_32.h"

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

/* Known compressed-payload magics (byte-wise in file), used to pick the
   codec and to scan for the payload when the header offset looks wrong. */
#define KP_MAGIC_GZIP    "\x1f\x8b\x08"
#define KP_MAGIC_ZSTD    "\x28\xb5\x2f\xfd"
#define KP_MAGIC_XZ      "\xfd\x37\x7a\x58\x5a"
#define KP_MAGIC_LZ4     "\x04\x22\x4d\x18"
#define KP_MAGIC_LZ4L    "\x02\x21\x4c\x18"
#define KP_MAGIC_LZMA    "\x5d\x00\x00"
#define KP_MAGIC_BZIP2   "BZh"
#define KP_PAYLOAD_SCAN_WINDOW (64 * 1024)

/* Five-byte ftrace NOP at start_kernel, replaced by a call rel32. */
#define CALL_PATCH_SIZE 5
/* 32-bit trampoline: push eax; call rel32 <kpimg entry>; pop eax; ret
   push eax = 0x50, call rel32 = 0xe8 + 4 bytes, pop eax = 0x58, ret = 0xc3
   Total: 8 bytes (padded like the 64-bit trampoline so rel32 stays in range) */
#define TRAMPOLINE_SIZE 8

static const uint8_t ftrace_nop[CALL_PATCH_SIZE] = { 0x0f, 0x1f, 0x44, 0x00, 0x00 };
static const uint8_t endbr32[4] = { 0xf3, 0x0f, 0x1e, 0xfb }; /* endbr32 for 32-bit */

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
   with __fentry__ resolved through kallsyms. */
static bool is_fentry_call_site(kallsym_t *kallsym, const uint8_t *flat, uint64_t call_site_offset)
{
    static char fentry_name[] = "__fentry__";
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
     offset 0:  endbr32, then the NOP at +4  (CONFIG_X86_KERNEL_IBT=y)
     offset 0:  endbr32, then "call __fentry__" at +4  (no FUNCTION_TRACER)
     offset 0:  "call __fentry__"  (classic -pg entry, no IBT)
   Returns 0 and fills *hook_offset on success, -1 when nothing matches. */
static int find_x86_32_hook_site(kallsym_t *kallsym, uint8_t *flat, uint64_t flat_size, uint64_t start_kernel_offset,
                              uint64_t *hook_offset)
{
    if (start_kernel_offset + 16 > flat_size) return -1;
    uint8_t *code = flat + start_kernel_offset;

    if (!memcmp(code, ftrace_nop, sizeof(ftrace_nop))) {
        *hook_offset = 0;
        return 0;
    }
    if (!memcmp(code, endbr32, sizeof(endbr32))) {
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
    return -1;
}

static int put_rel32_32(uint8_t *dst, uint8_t opcode, uint32_t source, uint32_t target)
{
    int64_t displacement = (int64_t)target - ((int64_t)source + 5);
    if (displacement < INT32_MIN || displacement > INT32_MAX) return -1;
    dst[0] = opcode;
    put_le32(dst + 1, (uint32_t)(int32_t)displacement);
    return 0;
}

bool is_x86_32_bzimage(const void *data, size_t size)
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
            tools_loge("decompress x86_32 payload failed: %d\n", rc);
            goto error;
        }
        if (stream.avail_out) {
            tools_loge("decompress x86_32 payload failed: truncated gzip stream\n");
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

    uint32_t magic = src[0] | (src[1] << 8) | (src[2] << 16) | ((uint32_t)src[3] << 24);
    if (magic != 0xFD2FB528) return -1; /* not ZSTD */

    unsigned long long const rSize = ZSTD_getFrameContentSize(src, src_size);
    if (rSize == ZSTD_CONTENTSIZE_ERROR) return -1;

    size_t buffer_size;
    if (rSize == ZSTD_CONTENTSIZE_UNKNOWN) {
        buffer_size = src_size * 10;
        if (buffer_size < (64u << 20)) buffer_size = 64u << 20;
        if (buffer_size > (512u << 20)) buffer_size = 512u << 20;
    } else {
        buffer_size = (size_t)rSize;
    }

    char *buffer = malloc(buffer_size);
    if (!buffer) return -1;

    ZSTD_DStream *dstream = ZSTD_createDStream();
    if (!dstream) {
        free(buffer);
        return -1;
    }
    size_t const init_result = ZSTD_initDStream(dstream);
    if (ZSTD_isError(init_result)) {
        ZSTD_freeDStream(dstream);
        free(buffer);
        return -1;
    }

    ZSTD_inBuffer in = { src, src_size, 0 };
    ZSTD_outBuffer outbuf = { buffer, buffer_size, 0 };

    while (in.pos < in.size) {
        if (outbuf.pos >= outbuf.size - 65536) {
            size_t new_size = outbuf.size * 2;
            if (new_size > (512u << 20)) new_size = 512u << 20;
            if (new_size == outbuf.size) break;
            char *new_buffer = realloc(buffer, new_size);
            if (!new_buffer) break;
            buffer = new_buffer;
            outbuf.dst = buffer;
            outbuf.size = new_size;
        }
        size_t const ret = ZSTD_decompressStream(dstream, &outbuf, &in);
        if (ZSTD_isError(ret)) {
            ZSTD_freeDStream(dstream);
            free(buffer);
            return -1;
        }
        if (ret == 0) break;
    }

    ZSTD_freeDStream(dstream);
    *out_size = outbuf.pos;
    *out = buffer;
    return 0;
}

static int xz_decompress(const uint8_t *src, size_t src_size, char **out, size_t *out_size)
{
    if (src_size < 6 || memcmp(src, KP_MAGIC_XZ, 6)) return -1;

    xz_crc32_init();
    struct xz_dec *s = xz_dec_init(XZ_DYNALLOC, 64u << 20);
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
        /* Unsupported integrity checks are warnings in multi-call mode;
           continue after the consumed header rather than resetting to it. */
        if (ret == XZ_UNSUPPORTED_CHECK) continue;
        if (ret != XZ_OK) {
            tools_loge("xz_decompress: xz_dec_run failed: %d\n", (int)ret);
            goto error;
        }
        if (b.out_pos == capacity) {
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

/* Legacy LZ4 stream (magic 02 21 4c 18): blocks each prefixed with a
   big-endian compressed size, terminated by a zero size word. */
static int lz4_legacy_decompress(const uint8_t *src, size_t src_size, char **out, size_t *out_size)
{
    if (src_size < 8 || memcmp(src, KP_MAGIC_LZ4L, 4)) return -1;

    size_t capacity = src_size * 8;
    if (capacity < (1u << 20)) capacity = 1u << 20;
    if (capacity > (512u << 20)) capacity = 512u << 20;
    char *buffer = malloc(capacity);
    if (!buffer) return -1;

    size_t in_pos = 4, out_pos = 0;
    for (;;) {
        if (in_pos + 4 > src_size) {
            tools_loge("lz4_legacy_decompress: truncated block header\n");
            goto error;
        }
        uint32_t be = ((uint32_t)src[in_pos] << 24) | ((uint32_t)src[in_pos + 1] << 16) |
                      ((uint32_t)src[in_pos + 2] << 8) | (uint32_t)src[in_pos + 3];
        in_pos += 4;
        if (be == 0) break;
        if (be > src_size - in_pos) {
            tools_loge("lz4_legacy_decompress: truncated block\n");
            goto error;
        }
        if (capacity - out_pos < (size_t)be + (be >> 8) + 64) {
            size_t need = out_pos + be + (be >> 8) + 64;
            if (need > (512u << 20)) goto error;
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

    size_t in_pos = 0, out_pos = 0;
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
        if (ret == 0) break;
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
        if (in_pos == src_size) {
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
        if (stream.total_out_lo32 == (unsigned int)capacity || stream.total_out_hi32 != 0) {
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

static int lzma_alone_decompress(const uint8_t *src, size_t src_size, char **out, size_t *out_size)
{
    if (src_size < 13 || memcmp(src, KP_MAGIC_LZMA, 3)) return -1;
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

static int elf32_load_phdrs(const x86_32_bzimage_t *image, Elf32_Ehdr **out_ehdr, Elf32_Phdr **out_phdr)
{
    if (!image || !image->elf || image->elf_size < sizeof(Elf32_Ehdr)) return -1;
    Elf32_Ehdr *ehdr = (Elf32_Ehdr *)image->elf;
    if (memcmp(ehdr->e_ident, ELFMAG, SELFMAG) || ehdr->e_ident[EI_CLASS] != ELFCLASS32 ||
        ehdr->e_ident[EI_DATA] != ELFDATA2LSB || ehdr->e_machine != EM_386 ||
        ehdr->e_phentsize != sizeof(Elf32_Phdr))
        return -1;
    if (ehdr->e_phoff > image->elf_size ||
        (size_t)ehdr->e_phnum * sizeof(Elf32_Phdr) > image->elf_size - ehdr->e_phoff)
        return -1;
    if (out_ehdr) *out_ehdr = ehdr;
    if (out_phdr) *out_phdr = (Elf32_Phdr *)(image->elf + ehdr->e_phoff);
    return 0;
}

/* Build the flat (physical-address-ordered) image from the ELF32 PT_LOAD
   segments, mirroring map_elf_load_segments() in x86_64.c. */
static int map_elf32_load_segments(x86_32_bzimage_t *image)
{
    Elf32_Ehdr *ehdr = NULL;
    Elf32_Phdr *phdr = NULL;
    if (elf32_load_phdrs(image, &ehdr, &phdr)) return -1;

    uint64_t phys_base = UINT64_MAX;
    uint64_t phys_end = 0;
    uint32_t virt_base = 0;

    for (int i = 0; i < ehdr->e_phnum; i++) {
        if (phdr[i].p_type != PT_LOAD) continue;
        if (phdr[i].p_filesz > phdr[i].p_memsz) return -1;
        if (phdr[i].p_offset > image->elf_size || phdr[i].p_filesz > image->elf_size - phdr[i].p_offset)
            return -1;
        if (!phdr[i].p_memsz) continue;
        if (phdr[i].p_paddr < phys_base) {
            phys_base = phdr[i].p_paddr;
            virt_base = phdr[i].p_vaddr;
        }
        uint64_t end = (uint64_t)phdr[i].p_paddr + phdr[i].p_memsz;
        if (end > phys_end) phys_end = end;
    }
    if (phys_base == UINT64_MAX || phys_end <= phys_base || phys_end - phys_base > INT_MAX) return -1;

    image->flat_size = (size_t)(phys_end - phys_base);
    image->flat = calloc(1, image->flat_size);
    if (!image->flat) return -1;
    image->phys_base = phys_base;
    image->virt_base = virt_base;

    for (int i = 0; i < ehdr->e_phnum; i++) {
        if (phdr[i].p_type != PT_LOAD || !phdr[i].p_filesz) continue;
        uint64_t flat_offset = (uint64_t)phdr[i].p_paddr - phys_base;
        if (flat_offset > image->flat_size || phdr[i].p_filesz > image->flat_size - flat_offset) return -1;
        memcpy(image->flat + flat_offset, image->elf + phdr[i].p_offset, phdr[i].p_filesz);
    }

    tools_logi("x86_32 bzImage payload: 0x%zx+0x%zx, ELF: 0x%zx, flat: 0x%zx, phys: 0x%llx, virt: 0x%llx\n",
               image->payload_start, image->payload_size, image->elf_size, image->flat_size,
               (unsigned long long)image->phys_base, (unsigned long long)image->virt_base);
    return 0;
}

int load_x86_32_bzimage(const char *path, x86_32_bzimage_t *image)
{
    memset(image, 0, sizeof(*image));

    char *data = NULL;
    int data_size = 0;
    read_file(path, &data, &data_size);
    if (!data || data_size <= 0) {
        free(data);
        return -1;
    }

    if (!is_x86_32_bzimage(data, data_size)) {
        free(data);
        return -1;
    }

    image->bzimage = data;
    image->bzimage_size = data_size;

    uint8_t setup_sects = (uint8_t)data[X86_SETUP_SECTS_OFFSET];
    if (!setup_sects) setup_sects = 4;
    size_t protected_start = ((size_t)setup_sects + 1) * 512;
    uint32_t payload_offset = get_le32((uint8_t *)data + X86_PAYLOAD_OFFSET_OFFSET);
    uint32_t payload_length = get_le32((uint8_t *)data + X86_PAYLOAD_LENGTH_OFFSET);
    image->payload_start = protected_start + payload_offset;
    image->payload_size = payload_length;
    tools_logi("setup_sects=%d, protected_start=0x%zx, payload_offset=0x%x, payload_length=0x%x\n", setup_sects,
               protected_start, payload_offset, payload_length);
    if (image->payload_start > image->bzimage_size ||
        image->payload_size > image->bzimage_size - image->payload_start) {
        tools_loge("x86_32 payload range error\n");
        goto error;
    }

    /* If the bytes at the computed payload_start are not a known compression
       magic, scan the first KP_PAYLOAD_SCAN_WINDOW bytes after
       protected_start for one and correct payload_start. */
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
    if (image->payload_start > image->bzimage_size ||
        image->payload_size > image->bzimage_size - image->payload_start) {
        tools_loge("x86_32 payload range error (after correction)\n");
        goto error;
    }

    const char *codec = payload_codec_name((const uint8_t *)image->bzimage + image->payload_start,
                                           image->bzimage_size - image->payload_start);
    tools_logi("payload codec: %s\n", codec ? codec : "unknown");
    /* Decompress with the codec selected by the payload magic. */
    if (payload_decompress((uint8_t *)image->bzimage + image->payload_start, image->payload_size, &image->elf,
                           &image->elf_size) != 0) {
        tools_loge("payload decompression failed (all codecs)\n");
        goto error;
    }
    tools_logi("elf_size=0x%zx\n", image->elf_size);
    if (map_elf32_load_segments(image)) goto error;
    return 0;

error:
    free_x86_32_bzimage(image);
    return -1;
}

/* Copy the patched flat image back into the ELF32 PT_LOAD file bytes. */
int sync_x86_32_flat_to_elf(x86_32_bzimage_t *image)
{
    Elf32_Ehdr *ehdr = NULL;
    Elf32_Phdr *phdr = NULL;
    if (!image || !image->flat || elf32_load_phdrs(image, &ehdr, &phdr)) return -1;
    for (int i = 0; i < ehdr->e_phnum; i++) {
        if (phdr[i].p_type != PT_LOAD || !phdr[i].p_filesz) continue;
        if (phdr[i].p_filesz > phdr[i].p_memsz || phdr[i].p_paddr < image->phys_base) return -1;
        uint64_t flat_offset = (uint64_t)phdr[i].p_paddr - image->phys_base;
        if (flat_offset > image->flat_size || phdr[i].p_filesz > image->flat_size - flat_offset) return -1;
        if (phdr[i].p_offset > image->elf_size || phdr[i].p_filesz > image->elf_size - phdr[i].p_offset)
            return -1;
        memcpy(image->elf + phdr[i].p_offset, image->flat + flat_offset, phdr[i].p_filesz);
    }
    return 0;
}

void free_x86_32_bzimage(x86_32_bzimage_t *image)
{
    if (image->bzimage) free(image->bzimage);
    if (image->flat) free(image->flat);
    if (image->elf) free(image->elf);
    if (image->suffix_payload) free(image->suffix_payload);
    memset(image, 0, sizeof(*image));
}

static void temp_template(char *buf, size_t buf_size, const char *tag)
{
    const char *dir = getenv("TMPDIR");
    if (!dir || !*dir) dir = getenv("TMP");
    if (!dir || !*dir) dir = getenv("TEMP");
    if (!dir || !*dir) dir = ".";
    snprintf(buf, buf_size, "%s/kptools-%s-XXXXXX", dir, tag);
}

static int external_gzip_compress(const char *tool, const uint8_t *src, size_t src_size, char **out,
                                  size_t *out_size)
{
    char tmp_in[512];
    char tmp_out[512];
    temp_template(tmp_in, sizeof(tmp_in), "ext32in");
    temp_template(tmp_out, sizeof(tmp_out), "ext32out");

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

static int gzip_compress(const uint8_t *src, size_t src_size, char **out, size_t *out_size)
{
    return external_gzip_compress("gzip -9 -n -c", src, src_size, out, out_size);
}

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
    stream.avail_in = src_size > UINT_MAX ? UINT_MAX : (uInt)src_size;
    stream.next_out = (Bytef *)buffer;
    stream.avail_out = capacity > UINT_MAX ? UINT_MAX : (uInt)capacity;

    int rc = deflate(&stream, Z_FINISH);
    if (rc != Z_STREAM_END) {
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
    memcpy(padded, *payload, *payload_size);
    memset(padded + *payload_size, 0, padding);
    free(*payload);
    *payload = padded;
    *payload_size = target_size;
    return 0;
}

/* Repack the patched bzImage: sync flat into the ELF32, re-compress the
   payload (escalating gzip backends like x86_64), pad back to the original
   slot, and rewrite the payload_length / syssize header fields. */
int write_x86_32_bzimage(x86_32_bzimage_t *image, const char *path)
{
    if (sync_x86_32_flat_to_elf(image)) return -1;

    char *payload = 0;
    size_t payload_size = 0;
    const char *backend = "gzip -9";
    if (gzip_compress((uint8_t *)image->elf, image->elf_size, &payload, &payload_size)) {
        payload = 0;
        payload_size = 0;
    }
    tools_logi("x86_32 payload compressed with %s: 0x%zx (slot 0x%zx)\n", backend, payload_size,
               image->payload_size);
    if (!payload || payload_size > image->payload_size) {
        free(payload);
        payload = 0;
        payload_size = 0;
        backend = "zlib";
        if (zlib_gzip_compress((uint8_t *)image->elf, image->elf_size, &payload, &payload_size)) {
            payload = 0;
            payload_size = 0;
        }
        tools_logi("x86_32 payload compressed with %s: 0x%zx (slot 0x%zx)\n", backend, payload_size,
                   image->payload_size);
    }
    if (!payload || payload_size > image->payload_size) {
        char *better = 0;
        size_t better_size = 0;
        if (!external_gzip_compress("libdeflate-gzip -12 -c", (uint8_t *)image->elf, image->elf_size, &better,
                                    &better_size)) {
            free(payload);
            payload = better;
            payload_size = better_size;
            backend = "libdeflate";
            tools_logi("x86_32 payload compressed with %s: 0x%zx (slot 0x%zx)\n", backend, payload_size,
                       image->payload_size);
        }
    }
    if (!payload || payload_size > image->payload_size) {
        char *better = 0;
        size_t better_size = 0;
        if (!external_gzip_compress("zopfli --gzip -c -i 5", (uint8_t *)image->elf, image->elf_size, &better,
                                    &better_size)) {
            free(payload);
            payload = better;
            payload_size = better_size;
            backend = "zopfli";
            tools_logi("x86_32 payload compressed with %s: 0x%zx (slot 0x%zx)\n", backend, payload_size,
                       image->payload_size);
        }
    }
    if (!payload || payload_size > image->payload_size) {
        tools_loge("cannot compress the extended x86_32 image into the fixed bzImage slot 0x%zx (best: %s 0x%zx)\n",
                   image->payload_size, backend, payload_size);
        free(payload);
        return -1;
    }
    if (gzip_pad_to_size(&payload, &payload_size, image->payload_size)) {
        free(payload);
        return -1;
    }

    size_t suffix_start = image->payload_start + image->payload_size;
    size_t suffix_size = image->bzimage_size - suffix_start;
    if (payload_size > UINT32_MAX || suffix_size < sizeof(uint32_t)) {
        free(payload);
        return -1;
    }

    size_t suffix_data_size = suffix_size - sizeof(uint32_t);
    size_t output_size = image->payload_start + payload_size + suffix_data_size + sizeof(uint32_t);
    uint32_t new_payload_len = (uint32_t)payload_size;
    char *output = malloc(output_size);
    if (!output) {
        free(payload);
        return -1;
    }

    memcpy(output, image->bzimage, image->payload_start);
    memcpy(output + image->payload_start, payload, payload_size);
    memcpy(output + image->payload_start + new_payload_len, image->bzimage + suffix_start, suffix_data_size);
    put_le32(output + X86_PAYLOAD_LENGTH_OFFSET, new_payload_len);

    /* syssize: paragraphs (16-byte units) from setup end to image end */
    uint8_t setup_sects = (uint8_t)output[X86_SETUP_SECTS_OFFSET];
    if (!setup_sects) setup_sects = 4;
    size_t prot_size = output_size - ((size_t)setup_sects + 1) * 512;
    put_le32(output + X86_SYSSIZE_OFFSET, (prot_size + 15) / 16);

    write_file(path, output, output_size, false);
    tools_logi("x86_32 bzImage repacked: payload 0x%zx -> 0x%zx, image 0x%zx -> 0x%zx\n", image->payload_size,
               payload_size, image->bzimage_size, output_size);
    free(output);
    free(payload);
    return 0;
}

static bool flat_range_ok(const x86_32_bzimage_t *image, uint64_t offset, uint64_t size)
{
    return offset <= image->flat_size && size <= image->flat_size - offset;
}

static bool add_size_checked(size_t a, size_t b, size_t *out)
{
    if (a > SIZE_MAX - b) return false;
    *out = a + b;
    return true;
}

static bool add_u64_checked(uint64_t a, uint64_t b, uint64_t *out)
{
    if (a > UINT64_MAX - b) return false;
    *out = a + b;
    return true;
}

static bool align_u64_checked(uint64_t value, uint64_t alignment, uint64_t *out)
{
    if (!alignment || (alignment & (alignment - 1))) return false;
    uint64_t masked;
    if (!add_u64_checked(value, alignment - 1, &masked)) return false;
    *out = masked & ~(alignment - 1);
    return true;
}

static bool bytes_are_zero(const void *data, size_t size)
{
    const uint8_t *p = data;
    for (size_t i = 0; i < size; i++) {
        if (p[i]) return false;
    }
    return true;
}

/* x86_32 kpimg blobs carry the preset after the entry code and before any
   materialized runtime BSS. Only accept a complete, correctly tagged preset. */
static preset_t *find_kpimg_preset_32(void *kpimg, size_t kpimg_size)
{
    char magic[MAGIC_LEN] = KP_MAGIC;
    for (size_t off = 0; off <= kpimg_size && sizeof(preset_t) <= kpimg_size - off; off++) {
        uintptr_t address = (uintptr_t)kpimg + off;
        if (address & (_Alignof(preset_t) - 1)) continue;
        preset_t *candidate = (preset_t *)address;
        if (!memcmp(candidate->header.magic, magic, MAGIC_LEN) &&
            (candidate->header.config_flags & CONFIG_FLAG_X86_32))
            return candidate;
    }
    return NULL;
}

/* Kernel virtual address of a flat-image offset, per PT_LOAD segment
   (vaddr - paddr is per-segment, not derivable from virt_base alone). */
static int flat_offset_to_va_32(const x86_32_bzimage_t *image, uint64_t flat_offset, uint32_t *va)
{
    Elf32_Ehdr *ehdr = NULL;
    Elf32_Phdr *phdr = NULL;
    if (elf32_load_phdrs(image, &ehdr, &phdr)) return -1;
    for (int i = 0; i < ehdr->e_phnum; i++) {
        if (phdr[i].p_type != PT_LOAD || !phdr[i].p_memsz || phdr[i].p_paddr < image->phys_base) continue;
        uint64_t segment_offset = (uint64_t)phdr[i].p_paddr - image->phys_base;
        if (flat_offset < segment_offset || flat_offset - segment_offset >= phdr[i].p_memsz) continue;
        uint64_t resolved = (uint64_t)phdr[i].p_vaddr + (flat_offset - segment_offset);
        if (resolved > UINT32_MAX) return -1;
        *va = (uint32_t)resolved;
        return 0;
    }
    return -1;
}

/* Find the executable PT_LOAD segment in the ELF32 program headers. */
static int find_exec_segment_32(x86_32_bzimage_t *image, Elf32_Phdr **out_seg, uint64_t *out_index)
{
    Elf32_Ehdr *ehdr = NULL;
    Elf32_Phdr *phdr = NULL;
    if (elf32_load_phdrs(image, &ehdr, &phdr)) return -1;
    for (int i = 0; i < ehdr->e_phnum; i++) {
        if (phdr[i].p_type == PT_LOAD && (phdr[i].p_flags & PF_X)) {
            *out_seg = &phdr[i];
            *out_index = (uint64_t)i;
            return 0;
        }
    }
    return -1;
}

/* Inject the kpimg payload (plus optional extra items) into a 32-bit bzImage.
   Mirrors inject_x86_kpimg_with_extra() in x86_64.c: the executable PT_LOAD is
   extended into the alignment gap that follows it, the blob is placed at the
   end of text, an 8-byte trampoline follows the blob, and start_kernel gets a
   call rel32 to the trampoline. */
static int inject_x86_32_kpimg_impl(x86_32_bzimage_t *image, void *kpimg, size_t kpimg_size,
                                    extra_config_t *extra_configs, int extra_config_num)
{
    if (!image || !image->flat || !image->elf || !kpimg || extra_config_num < 0 ||
        (extra_config_num && !extra_configs) || kpimg_size < sizeof(preset_t) ||
        kpimg_size < KP_X86_ENTRY_OFFSET + 8)
        return -1;

    preset_t *preset = find_kpimg_preset_32(kpimg, kpimg_size);
    if (!preset) {
        tools_loge("kpimg is not a complete x86_32 payload\n");
        return -1;
    }
    size_t preset_offset = (size_t)((char *)preset - (char *)kpimg);
    if (preset_offset < KP_X86_ENTRY_OFFSET + 8 || preset_offset > kpimg_size ||
        sizeof(preset_t) > kpimg_size - preset_offset) {
        tools_loge("x86_32 kpimg preset tail is truncated\n");
        return -1;
    }

    /* The extra stream is serialized independently after the complete raw
       kpimg. In particular, kpimg_size includes the materialized runtime BSS;
       extras must begin after that BSS, never inside it. */
    size_t extra_total = sizeof(patch_extra_item_t);
    for (int i = 0; i < extra_config_num; i++) {
        extra_config_t *config = extra_configs + i;
        patch_extra_item_t *item = config->item;
        if (!item || item->type == EXTRA_TYPE_NONE || item->args_size < 0 || item->con_size < 0 ||
            memcmp(item->magic, EXTRA_HDR_MAGIC, sizeof(item->magic)) ||
            (item->args_size && !config->set_args) || (item->con_size && !config->data)) {
            tools_loge("invalid x86_32 extra item at index %d\n", i);
            return -1;
        }
        size_t item_size = sizeof(*item);
        if (!add_size_checked(item_size, (size_t)item->args_size, &item_size) ||
            !add_size_checked(item_size, (size_t)item->con_size, &item_size) ||
            !add_size_checked(extra_total, item_size, &extra_total)) {
            tools_loge("x86_32 extra stream size overflow\n");
            return -1;
        }
    }
    size_t runtime_size;
    if (!add_size_checked(kpimg_size, extra_total, &runtime_size)) {
        tools_loge("x86_32 runtime size overflow\n");
        return -1;
    }

    kallsym_t kallsym;
    if (analyze_kallsym_info(&kallsym, image->flat, (int32_t)image->flat_size, X86, 0)) {
        tools_loge("cannot resolve x86_32 start_kernel\n");
        return -1;
    }
    int32_t start_kernel_offset = get_symbol_offset(&kallsym, image->flat, "start_kernel");
    if (start_kernel_offset < 0 || !flat_range_ok(image, (uint64_t)start_kernel_offset, HDR_BACKUP_SIZE)) {
        tools_loge("x86_32 start_kernel is unavailable\n");
        return -1;
    }

    uint64_t hook_offset = 0;
    if (find_x86_32_hook_site(&kallsym, (uint8_t *)image->flat, image->flat_size, (uint64_t)start_kernel_offset,
                              &hook_offset)) {
        tools_loge("unsupported x86_32 start_kernel prologue; expected a five-byte ftrace NOP, an endbr32 + NOP, "
                   "or a call __fentry__ slot\n");
        return -1;
    }
    uint64_t call_site_flat = (uint64_t)start_kernel_offset + hook_offset;
    uint8_t *call_site = (uint8_t *)image->flat + call_site_flat;

    /* Extend the executable PT_LOAD only into the zero alignment gap before a
       later PT_LOAD. Appending after the final load is deliberately forbidden:
       the i386 decompressor reservation does not cover such an append. */
    Elf32_Phdr *payload_segment = NULL;
    uint64_t payload_segment_index = 0;
    if (find_exec_segment_32(image, &payload_segment, &payload_segment_index)) {
        tools_loge("x86_32 image has no executable PT_LOAD segment\n");
        return -1;
    }
    Elf32_Ehdr *ehdr = NULL;
    Elf32_Phdr *phdr = NULL;
    if (elf32_load_phdrs(image, &ehdr, &phdr)) return -1;

    uint64_t orig_text_filesz = payload_segment->p_filesz;
    uint64_t orig_text_memsz = payload_segment->p_memsz;
    if (!orig_text_filesz || orig_text_filesz != orig_text_memsz ||
        payload_segment->p_paddr < image->phys_base) {
        tools_loge("x86_32 executable PT_LOAD has unsupported file/BSS geometry\n");
        return -1;
    }
    uint64_t segment_flat_base = (uint64_t)payload_segment->p_paddr - image->phys_base;
    uint64_t text_end_flat;
    uint64_t segment_phys_end;
    uint64_t file_ext_start;
    if (!add_u64_checked(segment_flat_base, orig_text_filesz, &text_end_flat) ||
        !add_u64_checked(payload_segment->p_paddr, orig_text_memsz, &segment_phys_end) ||
        !add_u64_checked(payload_segment->p_offset, orig_text_filesz, &file_ext_start) ||
        !flat_range_ok(image, segment_flat_base, orig_text_filesz) || file_ext_start > image->elf_size) {
        tools_loge("x86_32 executable PT_LOAD is outside the loaded image\n");
        return -1;
    }
    if (call_site_flat < segment_flat_base || call_site_flat > text_end_flat ||
        CALL_PATCH_SIZE > text_end_flat - call_site_flat) {
        tools_loge("x86_32 start_kernel hook is outside the executable file segment\n");
        return -1;
    }

    uint64_t next_phys = UINT64_MAX;
    uint64_t next_file = image->elf_size;
    for (int i = 0; i < ehdr->e_phnum; i++) {
        if (phdr[i].p_type != PT_LOAD || (uint64_t)i == payload_segment_index) continue;
        if (phdr[i].p_filesz > phdr[i].p_memsz) return -1;

        uint64_t other_phys_end = (uint64_t)phdr[i].p_paddr + phdr[i].p_memsz;
        if (phdr[i].p_memsz && phdr[i].p_paddr < segment_phys_end &&
            payload_segment->p_paddr < other_phys_end) {
            tools_loge("x86_32 executable PT_LOAD overlaps another physical load\n");
            return -1;
        }
        if (phdr[i].p_memsz && phdr[i].p_paddr >= segment_phys_end && phdr[i].p_paddr < next_phys)
            next_phys = phdr[i].p_paddr;

        uint64_t other_file_end = (uint64_t)phdr[i].p_offset + phdr[i].p_filesz;
        if (phdr[i].p_filesz && phdr[i].p_offset < file_ext_start && payload_segment->p_offset < other_file_end) {
            tools_loge("x86_32 executable PT_LOAD overlaps another file load\n");
            return -1;
        }
        if (phdr[i].p_filesz && phdr[i].p_offset >= file_ext_start && phdr[i].p_offset < next_file)
            next_file = phdr[i].p_offset;
    }
    if (next_phys == UINT64_MAX) {
        tools_loge("x86_32 payload needs an inter-segment gap; last-segment append is not supported\n");
        return -1;
    }
    if (next_phys < image->phys_base || next_file < file_ext_start) return -1;
    uint64_t gap_end_flat = next_phys - image->phys_base;
    uint64_t file_gap = next_file - file_ext_start;
    if (gap_end_flat < text_end_flat) return -1;

    uint64_t payload_flat_offset;
    uint64_t payload_end;
    uint64_t trampoline_flat_offset;
    uint64_t extension_end;
    if (!align_u64_checked(text_end_flat, 16, &payload_flat_offset) ||
        !add_u64_checked(payload_flat_offset, runtime_size, &payload_end) ||
        !align_u64_checked(payload_end, 16, &trampoline_flat_offset) ||
        !add_u64_checked(trampoline_flat_offset, TRAMPOLINE_SIZE, &extension_end) ||
        extension_end < text_end_flat) {
        tools_loge("x86_32 injection arithmetic overflow\n");
        return -1;
    }
    uint64_t extended_size = extension_end - text_end_flat;
    if (extension_end > gap_end_flat || extended_size > file_gap ||
        extended_size > UINT32_MAX - orig_text_filesz) {
        tools_loge("x86_32 text/data gap has no room for kpimg+extra: need 0x%llx, flat gap 0x%llx, file gap 0x%llx\n",
                   (unsigned long long)extended_size, (unsigned long long)(gap_end_flat - text_end_flat),
                   (unsigned long long)file_gap);
        return -1;
    }
    if (!flat_range_ok(image, text_end_flat, extended_size) || extended_size > SIZE_MAX ||
        !bytes_are_zero(image->flat + text_end_flat, (size_t)extended_size) ||
        !bytes_are_zero(image->elf + file_ext_start, (size_t)extended_size)) {
        tools_loge("x86_32 injection gap is not intact zero padding\n");
        return -1;
    }
    uint64_t new_text_filesz = orig_text_filesz + extended_size;

    uint32_t call_site_va = 0;
    if (flat_offset_to_va_32(image, call_site_flat, &call_site_va) ||
        trampoline_flat_offset < segment_flat_base || payload_flat_offset < segment_flat_base) {
        tools_loge("cannot map the x86_32 start_kernel hook to a kernel virtual address\n");
        return -1;
    }
    uint64_t trampoline_va64 = (uint64_t)payload_segment->p_vaddr + (trampoline_flat_offset - segment_flat_base);
    uint64_t payload_entry64 = (uint64_t)payload_segment->p_vaddr +
                               (payload_flat_offset + KP_X86_ENTRY_OFFSET - segment_flat_base);
    if (trampoline_va64 > UINT32_MAX || payload_entry64 > UINT32_MAX) {
        tools_loge("x86_32 injection virtual address overflow\n");
        return -1;
    }
    uint32_t trampoline_va = (uint32_t)trampoline_va64;
    uint32_t payload_entry = (uint32_t)payload_entry64;

    uint8_t trampoline_bytes[TRAMPOLINE_SIZE] = { 0x50, 0, 0, 0, 0, 0, 0x58, 0xc3 };
    uint8_t call_bytes[CALL_PATCH_SIZE];
    if (put_rel32_32(trampoline_bytes + 1, 0xe8, trampoline_va + 1, payload_entry) ||
        put_rel32_32(call_bytes, 0xe8, call_site_va, trampoline_va)) {
        tools_loge("x86_32 injection exceeds rel32 range\n");
        return -1;
    }

    setup_preset_t *setup = &preset->setup;
    setup->kimg_size = (int64_t)orig_text_filesz;
    setup->kpimg_size = (int64_t)kpimg_size;
    setup->kernel_size = (int64_t)new_text_filesz;
    setup->page_shift = 12;
    setup->setup_offset = (int64_t)payload_flat_offset;
    setup->start_offset = start_kernel_offset;
    setup->extra_size = (int64_t)extra_total;
    setup->map_offset = (int64_t)call_site_flat;
    setup->map_max_size = (int64_t)payload_segment_index;
    setup->paging_init_offset = (int64_t)trampoline_flat_offset;
    setup->x86_orig_text_filesz = (int64_t)orig_text_filesz;
    setup->x86_extended_size = (int64_t)extended_size;
    setup->x86_orig_payload_size = (int64_t)image->payload_size;
    setup->x86_orig_memsz = (int64_t)orig_text_memsz;
    memcpy(setup->header_backup, call_site, HDR_BACKUP_SIZE);

    bool is_android = !!(preset->header.config_flags & CONFIG_ANDROID);
    if (fillin_patch_config(&kallsym, image->flat, (int)image->flat_size, &setup->patch_config, 0, is_android, false))
        return -1;
    if (setup->patch_config.kallsyms_lookup_name)
        setup->kallsyms_lookup_name_offset = (int64_t)setup->patch_config.kallsyms_lookup_name;
    if (setup->patch_config.printk) setup->printk_offset = (int64_t)setup->patch_config.printk;
    if (!setup->kallsyms_lookup_name_offset) {
        tools_loge("x86_32 kernel has no usable kallsyms_lookup_name symbol\n");
        return -1;
    }

    /* All checks are complete before committing any image bytes or headers. */
    payload_segment->p_filesz = (uint32_t)new_text_filesz;
    payload_segment->p_memsz = (uint32_t)new_text_filesz;
    memcpy(call_site, call_bytes, sizeof(call_bytes));
    memcpy(image->flat + trampoline_flat_offset, trampoline_bytes, sizeof(trampoline_bytes));

    /* Copy the full raw blob exactly once. A runtime_size copy here would read
       beyond kpimg and overwrite the independently serialized extras. */
    memcpy(image->flat + payload_flat_offset, kpimg, kpimg_size);
    uint8_t *extra_dst = (uint8_t *)image->flat + payload_flat_offset + kpimg_size;
    for (int i = 0; i < extra_config_num; i++) {
        extra_config_t *config = extra_configs + i;
        patch_extra_item_t *item = config->item;
        memcpy(extra_dst, item, sizeof(*item));
        extra_dst += sizeof(*item);
        if (item->args_size) {
            size_t args_size = (size_t)item->args_size;
            size_t args_len = strnlen(config->set_args, args_size);
            memcpy(extra_dst, config->set_args, args_len);
            memset(extra_dst + args_len, 0, args_size - args_len);
            extra_dst += args_size;
        }
        if (item->con_size) {
            memcpy(extra_dst, config->data, (size_t)item->con_size);
            extra_dst += item->con_size;
        }
    }
    patch_extra_item_t empty_item = { 0 };
    memcpy(extra_dst, &empty_item, sizeof(empty_item));
    extra_dst += sizeof(empty_item);
    if (extra_dst != (uint8_t *)image->flat + payload_flat_offset + runtime_size) return -1;

    tools_logi("x86_32 kpimg injected: text segment extended by 0x%llx, start_kernel 0x%x (+%llu hook site), "
               "trampoline 0x%x, payload flat 0x%llx+0x%zx (kpimg 0x%zx + extra 0x%zx), entry 0x%x, "
               "kallsyms_lookup_name 0x%llx, printk 0x%llx\n",
               (unsigned long long)extended_size, call_site_va, (unsigned long long)hook_offset, trampoline_va,
               (unsigned long long)payload_flat_offset, runtime_size, kpimg_size, extra_total, payload_entry,
               (unsigned long long)setup->kallsyms_lookup_name_offset,
               (unsigned long long)setup->printk_offset);
    return 0;
}

int inject_x86_32_kpimg(x86_32_bzimage_t *image, void *kpimg, size_t kpimg_size)
{
    return inject_x86_32_kpimg_impl(image, kpimg, kpimg_size, NULL, 0);
}

int inject_x86_32_kpimg_with_extra(x86_32_bzimage_t *image, void *kpimg, size_t kpimg_size,
                                   extra_config_t *extra_configs, int extra_config_num)
{
    return inject_x86_32_kpimg_impl(image, kpimg, kpimg_size, extra_configs, extra_config_num);
}

static int validate_extra_region_32(const char *data, uint64_t region_size, size_t *item_count)
{
    if (region_size > SIZE_MAX || region_size < sizeof(patch_extra_item_t)) return -1;
    size_t size = (size_t)region_size;
    size_t pos = 0;
    size_t count = 0;
    for (;;) {
        if (pos > size || sizeof(patch_extra_item_t) > size - pos) return -1;
        patch_extra_item_t item;
        memcpy(&item, data + pos, sizeof(item));
        if (!add_size_checked(pos, sizeof(item), &pos)) return -1;
        if (item.type == EXTRA_TYPE_NONE) {
            if (pos != size || !bytes_are_zero(&item, sizeof(item))) return -1;
            if (item_count) *item_count = count;
            return 0;
        }
        if (memcmp(item.magic, EXTRA_HDR_MAGIC, sizeof(item.magic)) || item.args_size < 0 || item.con_size < 0)
            return -1;
        if (!add_size_checked(pos, (size_t)item.args_size, &pos) ||
            !add_size_checked(pos, (size_t)item.con_size, &pos) || pos > size)
            return -1;
        count++;
    }
}

/* setup_offset is the base of the complete kpimg blob. The KP magic belongs
   to .setup.header at a nonzero offset within that blob, with .setup.preset
   immediately following it and optional raw BSS after the preset. */
static preset_t *find_image_preset_32(x86_32_bzimage_t *image, size_t *saved_header_offset)
{
    char magic[MAGIC_LEN] = KP_MAGIC;
    for (size_t offset = 0; offset <= image->flat_size && sizeof(preset_t) <= image->flat_size - offset; offset++) {
        if (offset & (MAP_ALIGN - 1) || memcmp(image->flat + offset, magic, MAGIC_LEN)) continue;
        preset_t *candidate = (preset_t *)(image->flat + offset);
        setup_preset_t *setup = &candidate->setup;
        if (!(candidate->header.config_flags & CONFIG_FLAG_X86_32) || setup->setup_offset < 0 ||
            setup->kpimg_size <= 0 || setup->extra_size < 0 || setup->paging_init_offset < 0)
            continue;

        uint64_t base = (uint64_t)setup->setup_offset;
        uint64_t blob_size = (uint64_t)setup->kpimg_size;
        uint64_t extra_size = (uint64_t)setup->extra_size;
        uint64_t blob_end;
        uint64_t runtime_end;
        uint64_t expected_trampoline;
        if (!add_u64_checked(base, blob_size, &blob_end) ||
            !add_u64_checked(blob_end, extra_size, &runtime_end) ||
            !align_u64_checked(runtime_end, MAP_ALIGN, &expected_trampoline) ||
            expected_trampoline != (uint64_t)setup->paging_init_offset ||
            !flat_range_ok(image, base, blob_size) || !flat_range_ok(image, blob_end, extra_size) ||
            !flat_range_ok(image, expected_trampoline, TRAMPOLINE_SIZE) || offset < base || offset - base > blob_size ||
            sizeof(preset_t) > blob_size - (offset - base))
            continue;

        if (saved_header_offset) *saved_header_offset = offset;
        return candidate;
    }
    return NULL;
}

int remove_x86_32_kpimg(x86_32_bzimage_t *image)
{
    if (!image || !image->flat || !image->elf) return -1;

    size_t preset_header_offset = 0;
    preset_t *preset = find_image_preset_32(image, &preset_header_offset);
    if (!preset) {
        tools_loge("x86_32 kpimg preset not found\n");
        return -1;
    }

    /* Snapshot the setup before erasing the blob that contains it. */
    setup_preset_t setup;
    memcpy(&setup, &preset->setup, sizeof(setup));
    uint64_t payload_flat_offset = (uint64_t)setup.setup_offset;
    uint64_t blob_size = (uint64_t)setup.kpimg_size;
    uint64_t extra_size = (uint64_t)setup.extra_size;
    uint64_t runtime_size;
    uint64_t trampoline_offset = (uint64_t)setup.paging_init_offset;
    uint64_t entry_offset = (uint64_t)setup.map_offset;
    if (setup.map_offset < 0 || setup.extra_size < 0 ||
        !add_u64_checked(blob_size, extra_size, &runtime_size) ||
        !flat_range_ok(image, payload_flat_offset, runtime_size) ||
        !flat_range_ok(image, entry_offset, HDR_BACKUP_SIZE) ||
        validate_extra_region_32(image->flat + payload_flat_offset + blob_size, extra_size, NULL)) {
        tools_loge("x86_32 kpimg preset or extra stream is invalid\n");
        return -1;
    }
    if (setup.x86_orig_payload_size > 0 &&
        (image->payload_start > image->bzimage_size ||
         (uint64_t)setup.x86_orig_payload_size > image->bzimage_size - image->payload_start)) {
        tools_loge("x86_32 saved compressed-payload extent is invalid\n");
        return -1;
    }

    int64_t orig_text_filesz64 = setup.x86_orig_text_filesz;
    int64_t orig_text_memsz64 = setup.x86_orig_memsz;
    int64_t extended_size64 = setup.x86_extended_size;
    if (extended_size64 < 0 || orig_text_filesz64 < 0 || orig_text_memsz64 < 0) return -1;

    if (extended_size64 > 0) {
        if (!orig_text_filesz64) {
            tools_loge("x86_32 extension has no original segment size\n");
            return -1;
        }
        /* Early i386 patches did not record memsz separately; their injector
           required filesz == memsz, so the old file size is the safe fallback. */
        if (!orig_text_memsz64) orig_text_memsz64 = orig_text_filesz64;
        if (orig_text_filesz64 != orig_text_memsz64 || (uint64_t)orig_text_filesz64 > UINT32_MAX ||
            (uint64_t)extended_size64 > UINT32_MAX) {
            tools_loge("x86_32 saved segment geometry is unsupported\n");
            return -1;
        }

        Elf32_Ehdr *ehdr = NULL;
        Elf32_Phdr *phdr = NULL;
        if (elf32_load_phdrs(image, &ehdr, &phdr) || setup.map_max_size < 0 ||
            setup.map_max_size >= ehdr->e_phnum) {
            tools_loge("x86_32 saved segment index is invalid\n");
            return -1;
        }
        Elf32_Phdr *segment = &phdr[setup.map_max_size];
        if (segment->p_type != PT_LOAD || !(segment->p_flags & PF_X) || segment->p_paddr < image->phys_base) {
            tools_loge("x86_32 saved segment is not executable\n");
            return -1;
        }

        uint64_t orig_text_filesz = (uint64_t)orig_text_filesz64;
        uint64_t extended_size = (uint64_t)extended_size64;
        uint64_t expected_filesz;
        uint64_t segment_flat_base = (uint64_t)segment->p_paddr - image->phys_base;
        uint64_t ext_start;
        uint64_t ext_end;
        uint64_t file_ext_start;
        uint64_t expected_payload;
        if (!add_u64_checked(orig_text_filesz, extended_size, &expected_filesz) || expected_filesz > UINT32_MAX ||
            segment->p_filesz != expected_filesz || segment->p_memsz != expected_filesz ||
            !add_u64_checked(segment_flat_base, orig_text_filesz, &ext_start) ||
            !add_u64_checked(ext_start, extended_size, &ext_end) ||
            !add_u64_checked(segment->p_offset, orig_text_filesz, &file_ext_start) ||
            !align_u64_checked(ext_start, MAP_ALIGN, &expected_payload) || expected_payload != payload_flat_offset ||
            !add_u64_checked(trampoline_offset, TRAMPOLINE_SIZE, &expected_filesz) || expected_filesz != ext_end ||
            !flat_range_ok(image, ext_start, extended_size) || file_ext_start > image->elf_size ||
            extended_size > image->elf_size - file_ext_start || entry_offset < segment_flat_base ||
            entry_offset > ext_start || HDR_BACKUP_SIZE > ext_start - entry_offset) {
            tools_loge("x86_32 injected extent does not match its segment metadata\n");
            return -1;
        }

        /* The extension was verified to be zero padding at injection time, so
           restoring exactly this range recreates the original gap. Shrinking
           first would make sync skip these file bytes; clear both copies. */
        memset(image->flat + ext_start, 0, (size_t)extended_size);
        memset(image->elf + file_ext_start, 0, (size_t)extended_size);
        segment->p_filesz = (uint32_t)orig_text_filesz;
        segment->p_memsz = (uint32_t)orig_text_memsz64;
    } else {
        /* Reserved for an in-place placement that did not grow a PT_LOAD. */
        if (orig_text_filesz64 || orig_text_memsz64) return -1;
        memset(image->flat + payload_flat_offset, 0, (size_t)runtime_size);
        memset(image->flat + trampoline_offset, 0, TRAMPOLINE_SIZE);
    }

    memcpy(image->flat + entry_offset, setup.header_backup, HDR_BACKUP_SIZE);
    if (setup.x86_orig_payload_size > 0) image->payload_size = (size_t)setup.x86_orig_payload_size;

    tools_logi("x86_32 kpimg removed: blob 0x%llx+0x%llx, preset header 0x%zx, trampoline 0x%llx, "
               "restored call site 0x%llx\n",
               (unsigned long long)payload_flat_offset, (unsigned long long)runtime_size, preset_header_offset,
               (unsigned long long)trampoline_offset, (unsigned long long)entry_offset);
    return 0;
}

/* `kptools -l -i <bzImage>` for 32-bit: print patch info in the same INI-like
   format the arm64 / x86_64 paths emit, so the APatch manager parses all
   identically. */
int print_x86_32_bzimage_patch_info(const char *path)
{
    x86_32_bzimage_t image = { 0 };
    if (load_x86_32_bzimage(path, &image)) {
        tools_loge("load x86_32 bzImage failed: %s\n", path);
        return -1;
    }

    preset_t *found = find_image_preset_32(&image, NULL);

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
        size_t count = 0;
        uint64_t extra_offset;
        if (!add_u64_checked((uint64_t)found->setup.setup_offset, (uint64_t)found->setup.kpimg_size, &extra_offset) ||
            extra_offset > image.flat_size ||
            validate_extra_region_32(image.flat + extra_offset, (uint64_t)found->setup.extra_size, &count)) {
            tools_logw("x86_32 embedded extra stream is malformed\n");
            count = 0;
        }
        fprintf(stdout, "num=%zu\n", count);
    }

    free_x86_32_bzimage(&image);
    return 0;
}
