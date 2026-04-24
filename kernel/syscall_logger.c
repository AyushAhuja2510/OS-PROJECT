/*
 * syscall_logger.c — Linux Kernel Module for System Call Logging
 *
 * This module uses kprobes to intercept key system calls (openat, read, write, execve)
 * and logs the PID, process name, syscall name, and timestamp.
 *
 * Logs are exposed via /proc/syscall_log in CSV format.
 *
 * Usage:
 *   make
 *   sudo insmod syscall_logger.ko
 *   cat /proc/syscall_log
 *   sudo rmmod syscall_logger
 *
 * Author: AI-Based System Call Logger Project
 * License: GPL v2
 */

#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/kprobes.h>
#include <linux/proc_fs.h>
#include <linux/seq_file.h>
#include <linux/slab.h>
#include <linux/time.h>
#include <linux/timekeeping.h>
#include <linux/spinlock.h>
#include <linux/sched.h>

MODULE_LICENSE("GPL");
MODULE_AUTHOR("AI System Call Logger");
MODULE_DESCRIPTION("Kernel module to log system calls using kprobes");
MODULE_VERSION("1.0");

/* ─────────────────────────────────────────────
 * Configuration
 * ───────────────────────────────────────────── */

#define LOG_BUFFER_SIZE 4096  /* Max number of log entries (ring buffer) */
#define PROC_NAME "syscall_log"

/* ─────────────────────────────────────────────
 * Data Structures
 * ───────────────────────────────────────────── */

/* Single log entry */
struct syscall_entry {
    pid_t pid;                  /* Process ID */
    char comm[TASK_COMM_LEN];   /* Process name */
    char syscall[16];           /* System call name */
    struct timespec64 ts;       /* Timestamp */
};

/* Ring buffer for log entries */
static struct syscall_entry log_buffer[LOG_BUFFER_SIZE];
static int log_head = 0;       /* Next write position */
static int log_count = 0;      /* Total entries in buffer */
static DEFINE_SPINLOCK(log_lock);

/* ─────────────────────────────────────────────
 * Ring Buffer Helpers
 * ───────────────────────────────────────────── */

/*
 * add_log_entry — Add a new syscall log entry to the ring buffer.
 * @syscall_name: Name of the intercepted system call.
 *
 * Captures the current PID, process name, and timestamp.
 * Thread-safe via spinlock.
 */
static void add_log_entry(const char *syscall_name)
{
    unsigned long flags;
    struct syscall_entry *entry;

    spin_lock_irqsave(&log_lock, flags);

    entry = &log_buffer[log_head];
    entry->pid = current->pid;
    get_task_comm(entry->comm, current);
    strncpy(entry->syscall, syscall_name, sizeof(entry->syscall) - 1);
    entry->syscall[sizeof(entry->syscall) - 1] = '\0';
    ktime_get_real_ts64(&entry->ts);

    log_head = (log_head + 1) % LOG_BUFFER_SIZE;
    if (log_count < LOG_BUFFER_SIZE)
        log_count++;

    spin_unlock_irqrestore(&log_lock, flags);
}

/* ─────────────────────────────────────────────
 * Kprobe Handlers
 * ───────────────────────────────────────────── */

/*
 * Each kprobe intercepts a specific system call.
 * The pre_handler is called just before the syscall executes.
 */

/* --- sys_openat (file open) --- */
static struct kprobe kp_openat = {
    .symbol_name = "__x64_sys_openat",
};

static int handler_openat(struct kprobe *p, struct pt_regs *regs)
{
    add_log_entry("open");
    return 0;
}

/* --- sys_read --- */
static struct kprobe kp_read = {
    .symbol_name = "__x64_sys_read",
};

static int handler_read(struct kprobe *p, struct pt_regs *regs)
{
    add_log_entry("read");
    return 0;
}

/* --- sys_write --- */
static struct kprobe kp_write = {
    .symbol_name = "__x64_sys_write",
};

static int handler_write(struct kprobe *p, struct pt_regs *regs)
{
    add_log_entry("write");
    return 0;
}

/* --- sys_execve (process execution) --- */
static struct kprobe kp_execve = {
    .symbol_name = "__x64_sys_execve",
};

static int handler_execve(struct kprobe *p, struct pt_regs *regs)
{
    add_log_entry("execve");
    return 0;
}

/* ─────────────────────────────────────────────
 * /proc Interface
 * ───────────────────────────────────────────── */

/*
 * seq_file implementation to expose logs via /proc/syscall_log.
 * Output is CSV format: timestamp,pid,process_name,syscall_name
 */

static void *log_seq_start(struct seq_file *s, loff_t *pos)
{
    spin_lock(&log_lock);
    if (*pos >= log_count)
        return NULL;
    return pos;
}

static void *log_seq_next(struct seq_file *s, void *v, loff_t *pos)
{
    (*pos)++;
    if (*pos >= log_count)
        return NULL;
    return pos;
}

static void log_seq_stop(struct seq_file *s, void *v)
{
    spin_unlock(&log_lock);
}

static int log_seq_show(struct seq_file *s, void *v)
{
    loff_t *pos = v;
    int idx;
    struct syscall_entry *entry;

    /* Print CSV header on first entry */
    if (*pos == 0)
        seq_printf(s, "timestamp,pid,process_name,syscall_name\n");

    /* Calculate actual index in ring buffer */
    if (log_count < LOG_BUFFER_SIZE)
        idx = (int)*pos;
    else
        idx = (log_head + (int)*pos) % LOG_BUFFER_SIZE;

    entry = &log_buffer[idx];

    seq_printf(s, "%lld.%09ld,%d,%s,%s\n",
               (long long)entry->ts.tv_sec,
               entry->ts.tv_nsec,
               entry->pid,
               entry->comm,
               entry->syscall);

    return 0;
}

/* seq_operations structure */
static const struct seq_operations log_seq_ops = {
    .start = log_seq_start,
    .next  = log_seq_next,
    .stop  = log_seq_stop,
    .show  = log_seq_show,
};

static int log_proc_open(struct inode *inode, struct file *file)
{
    return seq_open(file, &log_seq_ops);
}

/* proc_ops structure (Linux 5.6+) */
static const struct proc_ops log_proc_ops = {
    .proc_open    = log_proc_open,
    .proc_read    = seq_read,
    .proc_lseek   = seq_lseek,
    .proc_release = seq_release,
};

/* ─────────────────────────────────────────────
 * Module Init / Exit
 * ───────────────────────────────────────────── */

static struct proc_dir_entry *proc_entry;

static int __init syscall_logger_init(void)
{
    int ret;

    pr_info("syscall_logger: Initializing module...\n");

    /* Set up kprobe handlers */
    kp_openat.pre_handler = handler_openat;
    kp_read.pre_handler   = handler_read;
    kp_write.pre_handler  = handler_write;
    kp_execve.pre_handler = handler_execve;

    /* Register kprobes */
    ret = register_kprobe(&kp_openat);
    if (ret < 0) {
        pr_err("syscall_logger: Failed to register kprobe for openat: %d\n", ret);
        return ret;
    }
    pr_info("syscall_logger: Registered kprobe for openat\n");

    ret = register_kprobe(&kp_read);
    if (ret < 0) {
        pr_err("syscall_logger: Failed to register kprobe for read: %d\n", ret);
        goto err_read;
    }
    pr_info("syscall_logger: Registered kprobe for read\n");

    ret = register_kprobe(&kp_write);
    if (ret < 0) {
        pr_err("syscall_logger: Failed to register kprobe for write: %d\n", ret);
        goto err_write;
    }
    pr_info("syscall_logger: Registered kprobe for write\n");

    ret = register_kprobe(&kp_execve);
    if (ret < 0) {
        pr_err("syscall_logger: Failed to register kprobe for execve: %d\n", ret);
        goto err_execve;
    }
    pr_info("syscall_logger: Registered kprobe for execve\n");

    /* Create /proc/syscall_log entry */
    proc_entry = proc_create(PROC_NAME, 0444, NULL, &log_proc_ops);
    if (!proc_entry) {
        pr_err("syscall_logger: Failed to create /proc/%s\n", PROC_NAME);
        ret = -ENOMEM;
        goto err_proc;
    }

    pr_info("syscall_logger: Module loaded. Logs available at /proc/%s\n", PROC_NAME);
    return 0;

/* Error cleanup — unregister in reverse order */
err_proc:
    unregister_kprobe(&kp_execve);
err_execve:
    unregister_kprobe(&kp_write);
err_write:
    unregister_kprobe(&kp_read);
err_read:
    unregister_kprobe(&kp_openat);
    return ret;
}

static void __exit syscall_logger_exit(void)
{
    /* Remove /proc entry */
    proc_remove(proc_entry);

    /* Unregister all kprobes */
    unregister_kprobe(&kp_openat);
    unregister_kprobe(&kp_read);
    unregister_kprobe(&kp_write);
    unregister_kprobe(&kp_execve);

    pr_info("syscall_logger: Module unloaded. Logged %d entries.\n", log_count);
}

module_init(syscall_logger_init);
module_exit(syscall_logger_exit);
