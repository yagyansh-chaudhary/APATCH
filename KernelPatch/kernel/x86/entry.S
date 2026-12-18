/* SPDX-License-Identifier: GPL-2.0-or-later */

.section .entry.text, "ax"
.globl kpimg_x86_entry
/* Called by the kernel-entry trampoline; preserve all GPRs and RFLAGS.
   Start with endbr64: the trampoline reaches this entry with an indirect
   "call rax", which faults under CET IBT (CONFIG_X86_KERNEL_IBT) unless the
   target begins with endbr64.  It is a 4-byte no-op everywhere else. */
kpimg_x86_entry:
    endbr64
    pushfq
    cld
    pushq %rax
    pushq %rbx
    pushq %rcx
    pushq %rdx
    pushq %rsi
    pushq %rdi
    pushq %rbp
    pushq %r8
    pushq %r9
    pushq %r10
    pushq %r11
    pushq %r12
    pushq %r13
    pushq %r14
    pushq %r15

    /* No serial-port debug output: writing to I/O port 0x3F8 is unsafe on
       machines where that port is not a UART (can raise an I/O fault in
       early boot). All diagnostics go through printk once the runtime is
       up. */
    call kpimg_x86_start

    popq %r15
    popq %r14
    popq %r13
    popq %r12
    popq %r11
    popq %r10
    popq %r9
    popq %r8
    popq %rbp
    popq %rdi
    popq %rsi
    popq %rdx
    popq %rcx
    popq %rbx
    popq %rax
    popfq
    ret

.section .note.GNU-stack, "", @progbits
