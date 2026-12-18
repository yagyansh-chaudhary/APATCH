#!/usr/bin/env bash
# Build a harness that runs the kernel's own PREBOOT inflate on a gzip payload,
# replicating __gunzip() control flow from lib/decompress_inflate.c exactly
# (buf != NULL, fill == NULL -> nofill, flush == NULL).
set -u
cd /root/kfetch || exit 1
mkdir -p harness
cat > harness/harness.c <<'EOF'
/* Harness: replicate kernel __gunzip() using the kernel's own zlib_inflate. */
#define STATIC static
#define PREBOOT
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* kernel mm shims */
#define malloc(s) kmalloc(s)
#define free(p) kfree(p)
#define kmalloc(s) malloc(s)
#define kfree(p) free(p)

/* Provide the pieces decompress_inflate.c expects */
static void error(char *x) { fprintf(stderr, "ERROR: %s\n", x); }

#include "zi/zutil.h"
#include "zi/inflate.h"
#include "zi/inftrees.h"
#include "zi/infutil.h"
/* inflate.c includes inftrees/inffast when STATIC */
#include "zi/inflate.c"
#include "zi/inftrees.c"
#include "zi/inffast.c"

static long nofill(void *buffer, unsigned long len) { return -1; }

/* __gunzip replica: buf != NULL, fill=NULL, flush=NULL */
static int my_gunzip(unsigned char *buf, long len, unsigned char *out_buf, long out_len, long *pos)
{
    unsigned char *zbuf = buf;
    struct z_stream_s *strm;
    int rc = -1;

    strm = malloc(sizeof(*strm));
    if (!strm) return -1;
    strm->workspace = malloc(sizeof(struct inflate_state));
    if (!strm->workspace) { free(strm); return -1; }

    if (len < 10 || zbuf[0] != 0x1f || zbuf[1] != 0x8b || zbuf[2] != 0x08) {
        if (pos) *pos = 0;
        error("Not a gzip file");
        goto out;
    }
    strm->next_in = zbuf + 10;
    strm->avail_in = len - 10;
    if (zbuf[3] & 0x8) {
        do {
            if (strm->avail_in == 0) { error("header error"); goto out; }
            --strm->avail_in;
        } while (*strm->next_in++);
    }
    strm->next_out = out_buf;
    strm->avail_out = out_len;

    rc = zlib_inflateInit2(strm, -MAX_WBITS);
    /* !flush: disable window */
    WS(strm)->inflate_state.wsize = 0;
    WS(strm)->inflate_state.window = NULL;

    while (rc == Z_OK) {
        if (strm->avail_in == 0) {
            long l = nofill(zbuf, 16*1024);
            if (l < 0) { rc = -1; error("read error"); break; }
            strm->next_in = zbuf;
            strm->avail_in = l;
        }
        rc = zlib_inflate(strm, 0);
        if (rc == Z_STREAM_END) { rc = 0; break; }
        else if (rc != Z_OK) { error("uncompression error"); rc = -1; }
    }
    if (pos) *pos = strm->next_in - zbuf + 8;
out:
    zlib_inflateEnd(strm);
    free(strm->workspace);
    free(strm);
    return rc;
}

int main(int argc, char **argv)
{
    /* argv[1] = bzImage file, argv[2] = payload offset (hex), argv[3] = payload_len (hex) */
    FILE *f = fopen(argv[1], "rb");
    fseek(f, 0, SEEK_END); long sz = ftell(f); fseek(f, 0, SEEK_SET);
    unsigned char *img = malloc(sz);
    fread(img, 1, sz, f); fclose(f);
    long off = strtol(argv[2], NULL, 16);
    long plen = strtol(argv[3], NULL, 16);
    long out_cap = 512L << 20;
    unsigned char *out = malloc(out_cap);
    long pos = 0;
    int rc = my_gunzip(img + off, plen, out, out_cap, &pos);
    printf("gunzip rc=%d pos=%#lx (stream end at payload+%#lx)\n", rc, pos, pos);
    return rc == 0 ? 0 : 1;
}
EOF
gcc -O1 -o harness/kerninflate harness/harness.c -I zi 2>&1 | head -20
ls -la harness/kerninflate 2>/dev/null && echo BUILD_OK
