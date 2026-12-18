/* SPDX-License-Identifier: GPL-2.0-or-later */
/* 
 * Copyright (C) 2023 bmax121. All Rights Reserved.
 * x86_32 variant of task_cred.c
 */

#include <log.h>
#include <stdbool.h>
#include <linux/cred.h>
#include <linux/sched.h>
#include <linux/sched/task.h>
#include <linux/vmalloc.h>
#include <baselib.h>
#include <linux/pid.h>
#include <asm/current.h>
#include <linux/security.h>
#include <syscall.h>
#include <uapi/linux/prctl.h>
#include <uapi/linux/magic.h>
#include <linux/capability.h>
#include <linux/seccomp.h>
#include <linux/sched/mm.h>
#include <ksyms.h>
#include <pgtable_x86_32.h>
#include <symbol.h>
#include <linux/mm_types.h>
#include <asm/processor.h>

#define TASK_COMM_LEN 16

#define TASK_STRUCT_MAX_SIZE 0x1800
#define THREAD_INFO_MAX_SIZE 0x90
#define CRED_MAX_SIZE 0x100
#define MM_STRUCT_MAX_SIZE 0xb0

struct mm_struct_offset mm_struct_offset = {
    .mmap_base_offset = -1,
    .task_size_offset = -1,
    .pgd_offset = -1,
    .map_count_offset = -1,
    .total_vm_offset = -1,
    .locked_vm_offset = -1,
    .pinned_vm_offset = -1,
    .data_vm_offset = -1,
    .exec_vm_offset = -1,
    .stack_vm_offset = -1,
    .start_code_offset = -1,
    .end_code_offset = -1,
    .start_data_offset = -1,
    .end_data_offset = -1,
    .start_brk_offset = -1,
    .brk_offset = -1,
    .start_stack_offset = -1,
    .arg_start_offset = -1,
    .arg_end_offset = -1,
    .env_start_offset = -1,
    .env_end_offset = -1,
};
KP_EXPORT_SYMBOL(mm_struct_offset);

struct task_struct_offset task_struct_offset = {
    .pid_offset = -1,
    .tgid_offset = -1,
    .thread_pid_offset = -1,
    .ptracer_cred_offset = -1,
    .real_cred_offset = -1,
    .cred_offset = -1,
    .fs_offset = -1,
    .files_offset = -1,
    .loginuid_offset = -1,
    .sessionid_offset = -1,
    .comm_offset = -1,
    .seccomp_offset = -1,
    .security_offset = -1,
    .stack_offset = -1,
    .tasks_offset = -1,
    .mm_offset = -1,
    .active_mm_offset = -1,
};
KP_EXPORT_SYMBOL(task_struct_offset);

struct cred_offset cred_offset = {
    .usage_offset = -1,
    .subscribers_offset = -1,
    .magic_offset = -1,
    .uid_offset = -1,
    .gid_offset = -1,
    .suid_offset = -1,
    .sgid_offset = -1,
    .euid_offset = -1,
    .egid_offset = -1,
    .fsuid_offset = -1,
    .fsgid_offset = -1,
    .securebits_offset = -1,
    .cap_inheritable_offset = -1,
    .cap_permitted_offset = -1,
    .cap_effective_offset = -1,
    .cap_bset_offset = -1,
    .cap_ambient_offset = -1,

    .user_offset = -1,
    .group_info_offset = -1,
};
KP_EXPORT_SYMBOL(cred_offset);

struct task_struct *init_task = 0;
struct mm_struct *init_mm = 0;

/* These symbols are defined in x86_32_runtime.c - declare as extern */
extern int thread_size;
extern int stack_in_task_offset;
extern kernel_cap_t full_cap;

int thread_info_in_task = 0;
KP_EXPORT_SYMBOL(thread_info_in_task);

int task_in_thread_info_offset = -1;
KP_EXPORT_SYMBOL(task_in_thread_info_offset);

int stack_end_offset = 0x90;
KP_EXPORT_SYMBOL(stack_end_offset);

int sp_el0_is_current = 0;
KP_EXPORT_SYMBOL(sp_el0_is_current);

int sp_el0_is_thread_info = 0;
KP_EXPORT_SYMBOL(sp_el0_is_thread_info);

/* x86_32: find comm offset of swapper task */
static int find_swapper_comm_offset(uint32_t addr, int max_size)
{
    if (!addr) return -1;
    const char *swapper = "swapper";
    int len = lib_strlen(swapper);
    for (int i = 0; i < max_size - len; i += 4) {
        if (!lib_memcmp((void *)(addr + i), swapper, len)) {
            return i;
        }
    }
    return -1;
}

/* x86_32: no sp_el0 register - use ESP directly */
int resolve_current()
{
    log_boot("current: \n");
    
    uint32_t sp;
    asm volatile("movl %%esp, %0" : "=r"(sp));

    log_boot("    sp: %x\n", sp);

    // default value
    sp_el0_is_current = 0;
    sp_el0_is_thread_info = 0;

    init_task = (struct task_struct *)kallsyms_lookup_name("init_task");
    uint32_t init_thread_union_addr = (uint32_t)kallsyms_lookup_name("init_thread_union");

    log_boot("    init_task addr lookup: %x\n", init_task);
    log_boot("    init_thread_union addr lookup: %x\n", init_thread_union_addr);

    /* On x86_32, current is accessed via FS base (per-cpu area) */
    /* We can't easily detect thread_info layout without running code */
    /* Use defaults and try to detect via stack scanning */
    
    // THREAD_SIZE and end_of_stack and CONFIG_THREAD_INFO_IN_TASK
    int thread_shift_cand[] = { 12, 13, 14, 15, 16 };
    for (int i = 0; i < sizeof(thread_shift_cand) / sizeof(thread_shift_cand[0]); i++) {
        int tsz = 1 << thread_shift_cand[i];
        uint32_t sp_low = sp & ~(tsz - 1);
        uint32_t psp = sp_low;
        for (; psp < sp_low + THREAD_INFO_MAX_SIZE; psp += sizeof(uint32_t)) {
            if (*(uint32_t *)psp == STACK_END_MAGIC) {
                if (psp == sp_low) {
                    thread_size = tsz;
                    stack_end_offset = 0;
                    thread_info_in_task = 1;
                } else {
                    thread_size = tsz;
                    stack_end_offset = psp - sp_low;
                    thread_info_in_task = 0;
                }
                break;
            }
        }
        if (thread_size > 0) {
            log_boot("    init stack end: %x\n", psp);
            break;
        }
    }

    if (!thread_size && init_thread_union_addr) {
        for (int i = 0; i < sizeof(thread_shift_cand) / sizeof(thread_shift_cand[0]); i++) {
            int tsz = 1 << thread_shift_cand[i];
            uint32_t sp_low = sp & ~(tsz - 1);
            if (sp_low != init_thread_union_addr) continue;

            thread_size = tsz;
            stack_end_offset = 0;
            thread_info_in_task = 1;
            log_boot("    stack size inferred from init_thread_union: %x\n", thread_size);
            break;
        }
    }

    if (!thread_size) {
        thread_size = 0x2000; /* 8KB default for x86_32 */
        stack_end_offset = 0;
        thread_info_in_task = 1;
        log_boot("    stack size fallback to x86_32 default: %x\n", thread_size);
    }

    log_boot("    thread_size: %x\n", thread_size);
    log_boot("    stack_end_offset: %x\n", stack_end_offset);
    log_boot("    thread_info_in_task: %x\n", thread_info_in_task);

    // task_in_thread_info_offset, 16 generally, see thread_info_be490
    if (!thread_info_in_task) {
        uint32_t thread_info_addr = (uint32_t)current_thread_info_sp();
        if (init_task) {
            for (uint32_t ptr = thread_info_addr; ptr < thread_info_addr + stack_end_offset; ptr += sizeof(uint32_t)) {
                uint32_t pv = *(uint32_t *)ptr;
                if (pv == (uint32_t)init_task) {
                    task_in_thread_info_offset = ptr - thread_info_addr;
                    break;
                }
            }
        } else { // unlikely
            for (uint32_t ptr = thread_info_addr; ptr < thread_info_addr + stack_end_offset; ptr += sizeof(uint32_t)) {
                uint32_t pv = *(uint32_t *)ptr;
                task_struct_offset.comm_offset = find_swapper_comm_offset(pv, TASK_STRUCT_MAX_SIZE);
                if (task_struct_offset.comm_offset > 0) {
                    init_task = (struct task_struct *)pv;
                    task_in_thread_info_offset = ptr - thread_info_addr;
                    log_boot("    init_task addr: %x\n", init_task);
                    log_boot("    comm_offset of task: %x\n", task_struct_offset.comm_offset);
                }
            }
        }
        log_boot("    task_in_thread_info_offset: %x\n", task_in_thread_info_offset);
    }

    if (task_struct_offset.comm_offset <= 0) {
        task_struct_offset.comm_offset = find_swapper_comm_offset((uint32_t)init_task, TASK_STRUCT_MAX_SIZE);
        log_boot("    comm_offset of task: %x\n", task_struct_offset.comm_offset);
    }

    // stack offset
    uint32_t stack_base = (sp & ~(thread_size - 1));
    for (uintptr_t i = (uintptr_t)init_task; i < (uintptr_t)init_task + TASK_STRUCT_MAX_SIZE; i += sizeof(uint32_t)) {
        uintptr_t val = *(uintptr_t *)i;
        if (stack_base == val) {
            stack_in_task_offset = i - (uintptr_t)init_task;
            task_struct_offset.stack_offset = stack_in_task_offset;
            break;
        }
    }
    log_boot("    stack offset of task: %x\n", task_struct_offset.stack_offset);

    return 0;
}

int resolve_task_offset()
{
    log_boot("struct task_struct: \n");
    
    if (!init_task) return -1;
    
    uint32_t *task = (uint32_t *)init_task;
    int found = 0;
    
    for (int i = 0; i < TASK_STRUCT_MAX_SIZE / sizeof(uint32_t); i++) {
        uint32_t val = task[i];
        
        /* pid / tgid */
        if (val == 0 || val == 1) {
            if (task_struct_offset.pid_offset < 0 && val == 0) {
                task_struct_offset.pid_offset = i * sizeof(uint32_t);
                found++;
            }
            if (task_struct_offset.tgid_offset < 0 && val == 1) {
                task_struct_offset.tgid_offset = i * sizeof(uint32_t);
                found++;
            }
        }
        
        /* cred pointers - must be in kernel address range */
        if (val >= 0xc0000000 && val < 0xf0000000) {
            if (task_struct_offset.cred_offset < 0) {
                task_struct_offset.cred_offset = i * sizeof(uint32_t);
                found++;
            } else if (task_struct_offset.real_cred_offset < 0) {
                task_struct_offset.real_cred_offset = i * sizeof(uint32_t);
                found++;
            }
        }
        
        /* stack pointer */
        if (val >= 0xc0000000 && task_struct_offset.stack_offset < 0) {
            task_struct_offset.stack_offset = i * sizeof(uint32_t);
            found++;
        }
        
        if (found >= 5) break;
    }
    
    log_boot("    pid_offset: %x\n", task_struct_offset.pid_offset);
    log_boot("    tgid_offset: %x\n", task_struct_offset.tgid_offset);
    log_boot("    cred_offset: %x\n", task_struct_offset.cred_offset);
    log_boot("    real_cred_offset: %x\n", task_struct_offset.real_cred_offset);
    log_boot("    stack_offset: %x\n", task_struct_offset.stack_offset);
    
    return 0;
}

int resolve_cred_offset()
{
    log_boot("struct cred: \n");
    
    if (!init_task || task_struct_offset.cred_offset < 0) return -1;
    
    uint32_t cred_addr = *(uint32_t *)((uint32_t)init_task + task_struct_offset.cred_offset);
    if (!cred_addr) return -1;
    
    uint32_t *cred = (uint32_t *)cred_addr;
    int found = 0;
    
    for (int i = 0; i < CRED_MAX_SIZE / sizeof(uint32_t); i++) {
        uint32_t val = cred[i];
        
        /* usage (refcount) - typically 2+ for init_cred */
        if (val >= 2 && val < 100 && cred_offset.usage_offset < 0) {
            cred_offset.usage_offset = i * sizeof(uint32_t);
            found++;
        }
        
        /* uid / gid - typically 0 for root */
        if (val == 0 && cred_offset.uid_offset < 0) {
            cred_offset.uid_offset = i * sizeof(uint32_t);
            found++;
        } else if (val == 0 && cred_offset.gid_offset < 0) {
            cred_offset.gid_offset = i * sizeof(uint32_t);
            found++;
        }
        
        /* capabilities */
        if (val != 0 && cred_offset.cap_inheritable_offset < 0) {
            cred_offset.cap_inheritable_offset = i * sizeof(uint32_t);
            found++;
        } else if (cred_offset.cap_permitted_offset < 0) {
            cred_offset.cap_permitted_offset = i * sizeof(uint32_t);
            found++;
        } else if (cred_offset.cap_effective_offset < 0) {
            cred_offset.cap_effective_offset = i * sizeof(uint32_t);
            found++;
        }
        
        if (found >= 6) break;
    }
    
    log_boot("    usage_offset: %x\n", cred_offset.usage_offset);
    log_boot("    uid_offset: %x\n", cred_offset.uid_offset);
    log_boot("    cap_inheritable_offset: %x\n", cred_offset.cap_inheritable_offset);
    
    return 0;
}

int resolve_mm_struct_offset()
{
    if (!init_mm) return 0;

    log_boot("struct mm_struct: \n");

    uintptr_t init_mm_addr = (uintptr_t)init_mm;
    if (!init_mm_addr) return 0;

    for (uintptr_t i = init_mm_addr; i < init_mm_addr + MM_STRUCT_MAX_SIZE; i += sizeof(uint32_t)) {
        uint32_t pgd = *(uint32_t *)i;
        if (pgd == phys_to_kimg(pgd_pa)) {
            mm_struct_offset.pgd_offset = i - init_mm_addr;
        }
    }
    log_boot("    pgd offset: %x\n", mm_struct_offset.pgd_offset);
    return 0;
}

int resolve_struct()
{
    full_cap = CAP_FULL_SET;

    int err = 0;

    if ((err = resolve_current())) goto out;

    if ((err = resolve_task_offset())) goto out;

    if ((err = resolve_cred_offset())) goto out;

    resolve_mm_struct_offset();

out:
    return err;
}
