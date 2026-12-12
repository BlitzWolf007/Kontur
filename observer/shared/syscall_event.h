#pragma once

#ifndef __VMLINUX_H__
#include <linux/types.h>
#endif

#include "hist.h"

#define KONTUR_SYSCALL_NUM_DURATION_BUCKETS KONTUR_HIST_BUCKETS

/*
 * Per-process syscall statistics (one entry per tracked tgid, per CPU).
 * Every field is a __u64 counter: userspace sums the per-CPU copies and
 * subtracts the previous snapshot to get per-interval deltas.
 */
typedef struct kontur_syscall_stats {
    __u64 duration_hist[KONTUR_SYSCALL_NUM_DURATION_BUCKETS];
    __u64 total_ns;        /* sum of all completed syscall durations */
    __u64 errors;
    __u64 start_failures;
    __u64 unmatched_exits;
    __u64 ringbuf_drops;
} kontur_syscall_stats_t;

/* Per (process, syscall number) counters. */
typedef struct kontur_pid_nr_key {
    __u32 pid;
    __u32 nr;
} kontur_pid_nr_key_t;

typedef struct kontur_syscall_nr_stats {
    __u64 count;
    __u64 total_ns;
    __u64 errors;
} kontur_syscall_nr_stats_t;

/* One record for each completed syscall slower than the configured threshold. */
typedef struct kontur_syscall_event {
    __u64 ts_ns;        /* entry timestamp */
    __u64 duration_ns;
    __u32 pid;          /* tgid (process ID) */
    __u32 tid;          /* kernel pid (thread ID) */
    __s64 syscall_nr;
    __u64 args[6];
    __s64 ret;
} kontur_syscall_event_t;
