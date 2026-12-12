#pragma once

#ifndef __VMLINUX_H__
#include <linux/types.h>
#endif

#define KONTUR_SYSCALL_NUM_DURATION_BUCKETS 5

typedef struct kontur_syscall_stats {
    __u64 duration_hist[KONTUR_SYSCALL_NUM_DURATION_BUCKETS];
    __u64 errors;
    __u64 start_failures;
    __u64 unmatched_exits;
    __u64 ringbuf_drops;
} kontur_syscall_stats_t;

typedef struct kontur_syscall_event {
    __u64 ts_ns;        /* entry timestamp */
    __u64 duration_ns;
    __u32 pid;          /* tgid (process ID) */
    __u32 tid;          /* kernel pid (thread ID) */
    __s64 syscall_nr;
    __u64 args[6];
    __s64 ret;
} kontur_syscall_event_t;
