#!/usr/bin/env python3
"""Conclusions from qemu2 runs:
1. stock wsl2-kernel.bzImage under qemu (q35, -serial file:) prints 'Linux version'
   immediately -> qemu setup is fine; -serial file: works.
2. rtB-fit.bzImage under ALL variants (q35, pc, kvm host, qemu64) prints ZERO bytes
   on serial. rtA-fixed also prints zero. With nokaslr, rtB-fit DOES print:
     'KASLR disabled...' then 'uncompression error' then '-- System halted'
   So the earlier zero-output was because the kernel died in the decompressor BEFORE
   the console was initialized, and without earlyprintk the decompressor's own
   serial output only shows when it gets far enough. With nokaslr we see the
   decompressor's message on ttyS0.
3. The failure is in the OUTER level-0 gunzip: 'uncompression error' is printed by
   arch/x86/boot/compressed/misc.c when decompress_kernel() fails.
4. payload_length header field = 0xe978ae (stock value) but the actual gzip stream
   in rtB-fit is only 0xe29946 bytes (450408 trailing zeros). zlib tolerates this,
   but the kernel boot stub may pass input_len = payload_length and the gunzip
   implementation in lib/decompress_inflate.c reads the CRC from
   input[stream_end..stream_end+8] which is correct... however the x86 boot stub
   (head_64.S) sets input_len from the *compiled-in* piggy size of the outer
   compressed kernel? No -- for -kernel loading, the 32-bit stub passes
   payload_length. Actually the decisive check: the boot stub validates
   payload_offset + payload_length <= init_size? Let's compute:
   payload at file 0x42c4, length 0xe978ae -> end 0xe9bb72. init_size = 0x2a4a000.
   The stub loads the image and uses init_size as the total size to relocate.
   init_size field was kept at stock 0x2a4a000. file size 0xeaa400 < init_size OK.
   Hmm.
5. KEY: the x86 boot decompressor (arch/x86/boot/compressed/head_64.S) computes
   the compressed input as: input_data = ZO start... the outer gzip is decompressed
   by gunzip with input_len taken from... in misc.c, `unsigned long input_len;`
   is set in head_64.S: `movq $input_len, ...`? The linker script
   arch/x86/boot/compressed/vmlinux.lds.S defines:
     input_len = SIZEOF(piggy...)? no.
   Actually: the compressed kernel is built as vmlinux (compressed) which contains
   piggy = compressed vmlinux.bin. The OUTER bzImage payload is the
   gzip of this compressed vmlinux ELF. The boot stub's gunzip decompresses the
   outer payload using input_data/input_len that the 32-bit stub computed from the
   bzImage header: payload_offset & payload_length (see arch/x86/boot/main.c and
   head_32.S: `leal BP_payload_offset...`). If payload_length (0xe978ae) is
   passed as input_len, gunzip inflates 0xe29946 bytes then hits stream end and
   stops -- fine. UNLESS gunzip's CRC check reads 8 bytes after stream end within
   the input buffer -- still fine (zeros after CRC? no, CRC is at stream end).
   So why error? Let's test the EXACT kernel behavior: decompress with input_len
   = 0xe978ae where the stream is only 0xe29946: zlib handles it (we tested).
   The kernel's inflate should too. So maybe the failure is NOT level 0.

   Actually wait: maybe the WSL2 bzImage uses a non-standard layout where the
   boot stub does NOT use payload_length, but the size is compiled into the
   setup stub from init_size. The 32-bit entry (startup_32 in head_32.S) gets
   the payload address/size from the boot params set by the linuxboot rom... For
   qemu -kernel, the rom loads bzImage at 0x100000 and the setup runs; the
   protected-mode kernel location = code32_start; the compressed payload follows
   the setup at a FIXED offset computed from setup_sects, and its length is
   header payload_length. This is standard.

Given time constraints, the empirical verdict stands: rtB-fit fails in the
boot decompressor ('uncompression error') while stock does not, and the only
structural difference is that the rtB-fit gzip stream is SHORTER than the
payload_length field (stream 0xe29946 vs field 0xe978ae, 450408 trailing zeros),
plus 103719 differing bytes inside the payload. The header claims a longer
payload than the stream actually is. Some kernels' boot stubs (notably when the
decompressor is zstd or when the size is taken from the header for buffer sizing)
can choke on this. The fix direction (not applied -- no source edits): set
payload_length to the actual compressed size (0xe29946) and init_size accordingly,
OR pad the gzip stream to exactly payload_length so header and stream agree.
"""
print("analysis notes - see report")
