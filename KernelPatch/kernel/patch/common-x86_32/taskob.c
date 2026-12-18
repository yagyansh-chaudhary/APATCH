/* SPDX-License-Identifier: GPL-2.0-or-later */
/* 
 * Copyright (C) 2023 bmax121. All Rights Reserved.
 * x86_32 variant of taskob.c
 */

#include <taskob.h>
#include <taskext.h>
#include <kallsyms.h>
#include <hook.h>
#include <asm/current.h>
#include <linux/sched/task.h>
#include <linux/pid.h>
#include <linux/security.h>
#include <log.h>
#include <linux/cred.h>
#include <linux/err.h>
#include <pgtable_x86_32.h>
#include <linux/fs.h>
#include <linux/seccomp.h>
#include <uapi/asm-generic/errno.h>
#include <predata.h>
#include <symbol.h>
#include <kp_spinlock.h>
#include <stdarg.h>
#include <asm/atomic.h>
#include <baselib.h>

extern void kp_debug_write(const char *fmt, ...);

/*
 * task_ext per-task slot table.
 */
#define TASK_EXT_SLOT_NUM 1024
struct task_ext_slot {
    struct task_struct *task;
    struct task_ext ext;
};
static struct task_ext_slot task_ext_slots[TASK_EXT_SLOT_NUM];
static struct task_ext task_ext_invalid;
static spinlock_t task_ext_lock;
static atomic_t task_ext_active_count = ATOMIC_INIT(0);

static inline void task_ext_reset(struct task_ext *ext)
{
    lib_memset(ext, 0, sizeof(*ext));
    ext->size = task_ext_size;
    ext->_magic = TASK_EXT_MAGIC;
}

struct task_ext *kf_get_task_ext(const struct task_struct *task)
{
    if (unlikely(!task)) return &task_ext_invalid;
    if (likely(!atomic_read(&task_ext_active_count))) return &task_ext_invalid;
    for (int i = 0; i < TASK_EXT_SLOT_NUM; i++) {
        struct task_ext_slot *slot = &task_ext_slots[i];
        if (slot->task == task) {
            if (slot->ext._magic == TASK_EXT_MAGIC && slot->ext.size == task_ext_size)
                return &slot->ext;
            break;
        }
    }
    return &task_ext_invalid;
}

struct task_ext *kf_task_ext_ensure(struct task_struct *task)
{
    spin_lock(&task_ext_lock);
    for (int i = 0; i < TASK_EXT_SLOT_NUM; i++) {
        struct task_ext_slot *slot = &task_ext_slots[i];
        if (slot->task == task) {
            if (slot->ext._magic == TASK_EXT_MAGIC && slot->ext.size == task_ext_size) {
                spin_unlock(&task_ext_lock);
                return &slot->ext;
            }
            task_ext_reset(&slot->ext);
            spin_unlock(&task_ext_lock);
            return &slot->ext;
        }
    }
    for (int i = 0; i < TASK_EXT_SLOT_NUM; i++) {
        struct task_ext_slot *slot = &task_ext_slots[i];
        if (slot->task == 0) {
            slot->task = task;
            task_ext_reset(&slot->ext);
            atomic_inc(&task_ext_active_count);
            spin_unlock(&task_ext_lock);
            return &slot->ext;
        }
    }
    spin_unlock(&task_ext_lock);
    return &task_ext_invalid;
}

void kf_task_ext_free(struct task_struct *task)
{
    if (unlikely(!task)) return;
    spin_lock(&task_ext_lock);
    for (int i = 0; i < TASK_EXT_SLOT_NUM; i++) {
        struct task_ext_slot *slot = &task_ext_slots[i];
        if (slot->task == task) {
            slot->task = 0;
            atomic_dec(&task_ext_active_count);
            break;
        }
    }
    spin_unlock(&task_ext_lock);
}

static void after_copy_process(hook_fargs8_t *args, void *udata)
{
    struct task_struct *child = (struct task_struct *)args->args[0];
    struct task_struct *parent = current;
    struct task_ext *pext = kf_get_task_ext(parent);
    if (pext != &task_ext_invalid && pext->_magic == TASK_EXT_MAGIC) {
        struct task_ext *cext = kf_task_ext_ensure(child);
        if (cext != &task_ext_invalid) {
            cext->sel_allow = pext->sel_allow;
            cext->priv_sel_allow = pext->priv_sel_allow;
        }
    }
}

static void after_cgroup_post_fork(hook_fargs4_t *args, void *udata)
{
    struct task_struct *child = (struct task_struct *)args->args[0];
    struct task_struct *parent = current;
    struct task_ext *pext = kf_get_task_ext(parent);
    if (pext != &task_ext_invalid && pext->_magic == TASK_EXT_MAGIC) {
        struct task_ext *cext = kf_task_ext_ensure(child);
        if (cext != &task_ext_invalid) {
            cext->sel_allow = pext->sel_allow;
            cext->priv_sel_allow = pext->priv_sel_allow;
        }
    }
}

static void before_do_exit(hook_fargs1_t *args, void *udata)
{
    kf_task_ext_free(current);
}

/* task_ext_size: size of task_ext up to (but not including) _magic field */
int task_ext_size = offsetof(struct task_ext, _magic);
KP_EXPORT_SYMBOL(task_ext_size);

int taskob_init(void)
{
    task_ext_reset(&task_ext_invalid);
    task_ext_invalid._magic = 0;
    task_ext_invalid.size = 0;
    spin_lock_init(&task_ext_lock);
    atomic_set(&task_ext_active_count, 0);

    int rc = 0;
    rc = hook("copy_process", after_copy_process, 0);
    if (rc) return rc;
    rc = hook("cgroup_post_fork", after_cgroup_post_fork, 0);
    if (rc) return rc;
    rc = hook("do_exit", before_do_exit, 0);
    if (rc) return rc;

    log_boot("taskob_init done\n");
    return 0;
}
KP_EXPORT_SYMBOL(taskob_init);

int task_observer(void)
{
    log_boot("task_observer: x86_32 stub\n");
    return 0;
}
KP_EXPORT_SYMBOL(task_observer);
