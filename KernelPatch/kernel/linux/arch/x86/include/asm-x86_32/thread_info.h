/* SPDX-License-Identifier: GPL-2.0-or-later */
/* x86_64 thread_info for the KernelPatch payload.
 * x86_64 always builds with CONFIG_THREAD_INFO_IN_TASK (since 4.9). */
#ifndef __ASM_THREAD_INFO_H
#define __ASM_THREAD_INFO_H

#include <asm/current.h>

struct thread_info
{
    unsigned long flags;      /* low level flags */
    unsigned long syscall_work; /* SYSCALL_WORK_ flags */
    unsigned int status;      /* thread synchronous flags */
    unsigned int cpu;         /* current CPU */
};

/*
 * thread information flag bit numbers (arch/x86/include/asm/thread_info.h)
 */
#define TIF_SYSCALL_TRACE 0    /* syscall trace active */
#define TIF_NOTIFY_RESUME 1    /* callback before returning to user */
#define TIF_SIGPENDING 2       /* signal pending */
#define TIF_NEED_RESCHED 3     /* rescheduling necessary */
#define TIF_SINGLESTEP 4       /* reenable single step on syscall return */
#define TIF_SSBD 5            /* Speculative store bypass disable */
#define TIF_SPEC_IB 9         /* Indirect branch speculation mitigation */
#define TIF_SYSCALL_EMU 7     /* syscall emulation active */
#define TIF_SECCOMP 8         /* secure computing */
#define TIF_NOTIFY_SIGNAL 10  /* signal notifications exist */

#define _TIF_SYSCALL_TRACE (1 << TIF_SYSCALL_TRACE)
#define _TIF_NOTIFY_RESUME (1 << TIF_NOTIFY_RESUME)
#define _TIF_SIGPENDING (1 << TIF_SIGPENDING)
#define _TIF_NEED_RESCHED (1 << TIF_NEED_RESCHED)
#define _TIF_SINGLESTEP (1 << TIF_SINGLESTEP)
#define _TIF_SYSCALL_EMU (1 << TIF_SYSCALL_EMU)
#define _TIF_SECCOMP (1 << TIF_SECCOMP)
#define _TIF_NOTIFY_SIGNAL (1 << TIF_NOTIFY_SIGNAL)

#endif
