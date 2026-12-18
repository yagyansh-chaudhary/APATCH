/* SPDX-License-Identifier: GPL-2.0-or-later */

.section .entry.text, "ax"
.globl kpimg_x86_32_entry
.type kpimg_x86_32_entry, @function
/* The injector calls blob+0. No C runs until every R_386_RELATIVE record has
   rebased the GOT, static pointers and exported symbol table. All addresses
   below are link-time differences added to the runtime PC, so this code itself
   needs neither a relocated global nor a text relocation. */
kpimg_x86_32_entry:
    pushfl
    cld
    pushal
    pushl %ds
    pushl %es
    pushl %fs
    pushl %gs

    movw $0x10, %ax
    movw %ax, %ds
    movw %ax, %es
    /* Keep FS/GS intact: FS may already address the kernel per-cpu area. */

    call .Lpc_base
.Lpc_base:
    popl %ebp                    /* ebp = runtime address of .Lpc_base */
    leal .Lrelocation_guard - .Lpc_base(%ebp), %edx
    cmpl $0, (%edx)
    jne .Lcall_start             /* REL records are in-place: apply only once */

    leal _kp_rel_start - .Lpc_base(%ebp), %esi
    leal _kp_rel_end - .Lpc_base(%ebp), %edi
    leal _kp_blob_start - .Lpc_base(%ebp), %ebx

.Lrelocate_next:
    cmpl %edi, %esi
    jae .Lrelocations_done
    movl 4(%esi), %eax          /* Elf32_Rel.r_info */
    andl $0xff, %eax            /* ELF32_R_TYPE */
    cmpl $8, %eax               /* R_386_RELATIVE */
    jne .Lrestore               /* build gates make this unreachable */
    movl 0(%esi), %eax          /* Elf32_Rel.r_offset */
    addl %ebx, %eax
    movl (%eax), %ecx           /* REL addend is the original word */
    addl %ebx, %ecx
    movl %ecx, (%eax)
    addl $8, %esi               /* sizeof(Elf32_Rel) */
    jmp .Lrelocate_next

.Lrelocations_done:
    movl $1, (%edx)

.Lcall_start:
    call kpimg_x86_32_start

.Lrestore:
    popl %gs
    popl %fs
    popl %es
    popl %ds
    popal
    popfl
    ret
.size kpimg_x86_32_entry, . - kpimg_x86_32_entry

.section .bss, "aw", @nobits
.align 4
.Lrelocation_guard:
    .long 0

.section .note.GNU-stack, "", @progbits
