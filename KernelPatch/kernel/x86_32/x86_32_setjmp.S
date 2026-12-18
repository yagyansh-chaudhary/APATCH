/* SPDX-License-Identifier: GPL-2.0-or-later */

.section .text, "ax"
.globl setjmp_32
.type setjmp_32, @function
setjmp_32:
    movl 4(%esp), %eax        /* env pointer */
    movl %ebx, 0(%eax)
    movl %esi, 4(%eax)
    movl %edi, 8(%eax)
    movl %ebp, 12(%eax)
    movl %esp, 16(%eax)       /* stack points at the saved return address */
    movl 0(%esp), %ecx
    movl %ecx, 20(%eax)
    xorl %eax, %eax
    ret
.size setjmp_32, .-setjmp_32

.globl longjmp_32
.type longjmp_32, @function
longjmp_32:
    movl 4(%esp), %eax        /* env pointer */
    movl 8(%esp), %edx        /* value returned from setjmp_32 */
    movl 0(%eax), %ebx
    movl 4(%eax), %esi
    movl 8(%eax), %edi
    movl 12(%eax), %ebp
    movl 16(%eax), %esp
    movl 20(%eax), %ecx
    movl %ecx, 0(%esp)        /* restore the continuation's return address */
    testl %edx, %edx
    jnz 1f
    movl $1, %edx             /* setjmp_32 must not return zero twice */
1:
    movl %edx, %eax           /* longjmp value is returned in EAX, not env */
    ret
.size longjmp_32, .-longjmp_32

.section .note.GNU-stack, "", @progbits
