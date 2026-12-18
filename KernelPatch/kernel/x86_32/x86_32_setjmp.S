/* SPDX-License-Identifier: GPL-2.0-or-later */

.section .text
.globl setjmp_32
.globl longjmp_32

/* int setjmp_32(jmp_buf env) */
setjmp_32:
    movl 4(%esp), %eax        /* env pointer */
    movl %ebx, (%eax)         /* save ebx */
    movl %esi, 4(%eax)        /* save esi */
    movl %edi, 8(%eax)        /* save edi */
    movl %ebp, 12(%eax)       /* save ebp */
    movl %esp, 16(%eax)       /* save esp */
    movl 0(%esp), %ecx        /* return address */
    movl %ecx, 20(%eax)       /* save eip */
    xorl %eax, %eax           /* return 0 */
    ret

/* void longjmp_32(jmp_buf env, int val) */
longjmp_32:
    movl 4(%esp), %eax        /* env pointer */
    movl 8(%esp), %edx        /* val */
    movl (%eax), %ebx         /* restore ebx */
    movl 4(%eax), %esi        /* restore esi */
    movl 8(%eax), %edi        /* restore edi */
    movl 12(%eax), %ebp       /* restore ebp */
    movl 16(%eax), %esp       /* restore esp */
    movl 20(%eax), %ecx       /* restore eip */
    testl %edx, %edx
    jnz 1f
    incl %edx                 /* if val == 0, return 1 instead */
1:
    jmp *%ecx                 /* jump to saved eip */

.section .note.GNU-stack, "", @progbits
